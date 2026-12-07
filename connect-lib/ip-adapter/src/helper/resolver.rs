use super::*;
use std::{
    ffi::CString,
    net::Ipv6Addr,
    sync::Mutex as Lock,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
mod forward;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub project: String,
    pub network: String,
    pub binding: String,
    pub selector: String,
    pub authority: String,
    pub interface: String,
    pub host: Ipv6Addr,
    pub suffix: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub scope: Scope,
    pub index: u32,
    pub until_ms: u64,
}

pub fn index(name: &str) -> io::Result<u32> {
    let name = CString::new(name).map_err(|_| invalid("invalid link name"))?;
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

pub async fn hold(socket: &Path, lease: Lease) -> io::Result<()> {
    let stream = UnixStream::connect(socket).await?;
    if stream.peer_cred()?.uid() != 0 {
        return Err(invalid("resolver helper must be root"));
    }
    let (read, mut write) = tokio::io::split(stream);
    send_frame(
        &mut write,
        &serde_json::to_vec(&Request {
            resolver: Some(lease),
            version: VERSION,
            approval: None,
            inspect: false,
            managed: false,
        })?,
    )
    .await?;
    receive(&mut reader(read, MAX_CONTROL)).await?;
    Ok(())
}

#[derive(Default)]
struct State {
    links: HashMap<u32, Approval>,
    claims: HashMap<u64, Claim>,
    next: u64,
}
struct Claim {
    lease: Lease,
    deadline: Instant,
    port: Option<u16>,
    forwarder: Option<JoinHandle<()>>,
    installed: bool,
}

#[derive(Clone, Default)]
pub(super) struct Registry {
    state: Arc<Lock<State>>,
    revision: watch::Sender<u64>,
}
pub(super) struct Link {
    registry: Registry,
    index: u32,
}

fn overlaps(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_suffix(right)
            .is_some_and(|prefix| prefix.ends_with('.'))
        || right
            .strip_suffix(left)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn approved_port(scope: &Scope) -> Option<u16> {
    let resolv = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    let mut local = false;
    let mut root_search = false;
    for line in resolv.lines() {
        let fields: Vec<_> = line.split(['#', ';']).next()?.split_whitespace().collect();
        match fields.as_slice() {
            ["nameserver", "127.0.0.1"] => local = true,
            ["search", "."] => root_search = true,
            ["nameserver" | "search" | "domain", ..] => return None,
            _ => (),
        }
    }
    if !local || !root_search {
        return None;
    }
    let path = Path::new("/etc/datum-connect/dnsmasq.d").join(format!("{}.conf", scope.interface));
    trusted_path(&path, false).ok()?;
    let metadata = std::fs::metadata(&path).ok()?;
    if !metadata.is_file() || metadata.len() > 8192 {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let (header, rule) = text.split_once('\n')?;
    let matches = header
        .strip_prefix("# connect-resolver ")
        .and_then(|json| serde_json::from_str::<Scope>(json).ok())
        .as_ref()
        == Some(scope);
    let port = rule
        .strip_prefix(&format!("server=/{}/127.0.0.1#", scope.suffix))?
        .strip_suffix('\n')?
        .parse::<u16>()
        .ok()?;
    let unprivileged = std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()?
        .trim()
        .parse::<u16>()
        .ok()?;
    (matches && (54..1024).contains(&port) && port < unprivileged).then_some(port)
}

fn current_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| {
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
        })
}

impl State {
    fn eligible(&self, id: u64) -> bool {
        let claim = &self.claims[&id];
        let lease = &claim.lease;
        claim.port.is_some()
            && Instant::now() < claim.deadline
            && current_ms() < lease.until_ms
            && self.links.contains_key(&lease.index)
            && !self.claims.iter().any(|(other_id, other)| {
                *other_id != id
                    && (overlaps(&other.lease.scope.suffix, &lease.scope.suffix)
                        || other.lease.scope.host == lease.scope.host)
            })
            && !self.links.values().any(|link| {
                link.assigned_address.addr() == lease.scope.host
                    || link
                        .tun_routes()
                        .iter()
                        .any(|route| route.contains(&IpAddr::V6(lease.scope.host)))
            })
    }
}

impl Registry {
    fn changed(&self) {
        self.revision
            .send_modify(|value| *value = value.wrapping_add(1));
    }
    pub(super) fn attach(&self, name: &str, approval: &Approval) -> io::Result<Link> {
        let index = index(name)?;
        self.state
            .lock()
            .unwrap()
            .links
            .insert(index, approval.clone());
        self.changed();
        Ok(Link {
            registry: self.clone(),
            index,
        })
    }
    pub(super) async fn serve(
        &self,
        lease: Lease,
        read: &mut Reader,
        _write: &mut WriteHalf<UnixStream>,
    ) -> io::Result<()> {
        let mut revision = self.revision.subscribe();
        let (id, deadline) = {
            let mut state = self.state.lock().unwrap();
            let link = state
                .links
                .get(&lease.index)
                .ok_or_else(|| invalid("not a managed link"))?;
            let scope = &lease.scope;
            if scope.interface != link.interface_name
                || index(&scope.interface)? != lease.index
                || !crate::unicast(IpAddr::V6(scope.host))
                || scope.suffix.len() > 253
                || !scope.suffix.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label.bytes().all(|byte| {
                            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                        })
                })
            {
                return Err(invalid("invalid resolver scope"));
            }
            let deadline = Instant::now()
                .checked_add(Duration::from_millis(
                    lease
                        .until_ms
                        .checked_sub(current_ms())
                        .ok_or_else(|| invalid("expired resolver"))?,
                ))
                .ok_or_else(|| invalid("invalid resolver deadline"))?;
            let id = state.next;
            state.next = state
                .next
                .checked_add(1)
                .ok_or_else(|| invalid("lease capacity"))?;
            let port = approved_port(scope);
            state.claims.insert(
                id,
                Claim {
                    lease,
                    deadline,
                    port,
                    forwarder: None,
                    installed: false,
                },
            );
            (id, deadline)
        };
        let guard = ClaimGuard {
            registry: self.clone(),
            id,
        };
        self.changed();
        loop {
            if !guard.refresh()? {
                break;
            }
            tokio::select! { _=receive(read)=>break, _=tokio::time::sleep_until(deadline.into())=>break, _=revision.changed()=>{} }
        }
        Ok(())
    }
}

struct ClaimGuard {
    registry: Registry,
    id: u64,
}
fn route(lease: &Lease, add: bool) -> io::Result<()> {
    if index(&lease.scope.interface)? != lease.index {
        return Err(invalid("resolver link replaced"));
    }
    let status = std::process::Command::new(crate::linux::ip_executable()?)
        .args([
            "-6",
            "route",
            if add { "add" } else { "del" },
            &format!("{}/128", lease.scope.host),
            "dev",
            &lease.scope.interface,
            "proto",
            "186",
            "metric",
            "53128",
        ])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            "exclusive resolver host route operation failed",
        ))
    }
}
impl ClaimGuard {
    fn refresh(&self) -> io::Result<bool> {
        let mut state = self.registry.state.lock().unwrap();
        let eligible = state.eligible(self.id);
        let attached = state
            .links
            .contains_key(&state.claims[&self.id].lease.index);
        let claim = state.claims.get_mut(&self.id).unwrap();
        if !attached {
            return Ok(false);
        }
        if claim.installed != eligible {
            if !eligible {
                claim.stop_forwarder();
            }
            route(&claim.lease, eligible)?;
            claim.installed = eligible;
            if eligible {
                claim.start_forwarder()?;
            }
        }
        Ok(attached)
    }
}
impl Drop for ClaimGuard {
    fn drop(&mut self) {
        let mut state = self.registry.state.lock().unwrap();
        if let Some(mut claim) = state.claims.remove(&self.id) {
            claim.stop_forwarder();
            if claim.installed && state.links.contains_key(&claim.lease.index) {
                let _ = route(&claim.lease, false);
            }
        }
        drop(state);
        self.registry.changed();
    }
}
impl Claim {
    fn start_forwarder(&mut self) -> io::Result<()> {
        self.forwarder = Some(forward::start(
            self.port.unwrap(),
            self.lease.index,
            self.lease.scope.clone(),
        )?);
        Ok(())
    }
    fn stop_forwarder(&mut self) {
        if let Some(task) = self.forwarder.take() {
            task.abort();
        }
    }
}
impl Link {
    pub(super) fn permits(&self, packet: &[u8], sending: bool) -> bool {
        if packet.len() < 48
            || packet[0] >> 4 != 6
            || !matches!(packet[6], 6 | 17)
            || packet[if sending { 42..44 } else { 40..42 }] != 53u16.to_be_bytes()
        {
            return false;
        }
        let state = self.registry.state.lock().unwrap();
        let local = state.links[&self.index].assigned_address.addr();
        state.claims.iter().any(|(id, claim)| {
            claim.lease.index == self.index && claim.installed && state.eligible(*id) && {
                let remote = IpAddr::V6(claim.lease.scope.host);
                let (src, dst) = if sending {
                    (local, remote)
                } else {
                    (remote, local)
                };
                host_pair(packet, src, dst)
            }
        })
    }
}
impl Drop for Link {
    fn drop(&mut self) {
        self.registry
            .state
            .lock()
            .unwrap()
            .links
            .remove(&self.index);
        self.registry.changed();
    }
}
