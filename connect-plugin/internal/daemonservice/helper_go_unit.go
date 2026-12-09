package daemonservice

// goHelperTemplateUnit is connect-daemon/packaging/systemd/
// datum-connect-network-helper@.service, which the plugin installs when the
// host has no template unit of its own. Each instance's drop-in replaces its
// ExecStart with the executable the plugin installed. A test keeps the two
// files the same.
const goHelperTemplateUnit = `# Datum Connect network helper, one instance per local user.
#
# The instance name is the numeric user ID whose connectd the helper serves:
#
#   systemctl enable --now datum-connect-network-helper@1000.service
#
# The helper runs as root with two capabilities and no network access of its
# own. It holds no cloud credentials. It reads its approvals, and the
# standing policy for networks without one, from
# /var/lib/datum-connect-network-<uid>/networks.json, which an administrator
# writes with "connect-network-helper approve -uid <uid>", and serves
# connectd.sock in the same directory to that user alone.
#
# The datumctl connect plugin installs the helper under
# /usr/libexec/datum-connect/<uid>/ by its SHA-256 and points the instance
# at it with a drop-in that replaces ExecStart.

[Unit]
Description=Datum Connect network helper for user %i
Documentation=https://github.com/datum-cloud/connect
# Without approvals there is nothing to serve. "approve" creates the file.
ConditionPathExists=/var/lib/datum-connect-network-%i/networks.json
After=local-fs.target

[Service]
Type=exec
ExecStart=/usr/libexec/datum-connect/connect-network-helper serve -uid %i
# A restarted helper deletes the interfaces its predecessor left behind
# before it serves anyone, so a crash does not strand routes for long.
Restart=always
RestartSec=2

# Root-owned state: the approval file, the socket and its lock, and the
# record of the forwarding settings a site interface turned on. 0711 lets
# the user reach the socket by name without listing the directory.
StateDirectory=datum-connect-network-%i
StateDirectoryMode=0711
UMask=0077

# CAP_NET_ADMIN creates the TUN interface, changes addresses and routes over
# netlink, loads the nftables packet filters, and writes the net sysctls.
# CAP_CHOWN gives the
# socket to the user. Root needs nothing else here: it owns the files it
# reads and writes.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN
AmbientCapabilities=
NoNewPrivileges=yes

# The helper must act on the host's network namespace, so PrivateNetwork is
# off. It still opens no IP sockets for traffic: AF_INET is here only for
# the interface ioctls the TUN library makes, and IPAddressDeny blocks any
# packet the process itself would send or receive. Packets on the TUN
# interface are not affected.
PrivateNetwork=no
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET
IPAddressDeny=any

# When an approval has DNS, the helper runs resolvectl to set split DNS on
# the interface. resolvectl reaches systemd-resolved over the system D-Bus
# socket, which is AF_UNIX and so allowed above, and reads /etc/resolv.conf.
# On a host without systemd-resolved the helper changes no DNS and the
# daemon's status says what to configure by hand.

# Every interface the helper creates gets an nftables table that drops what
# arrives on it until a network is applied. The helper runs nft from
# /usr/sbin/nft or /sbin/nft, never from PATH, and talks to the kernel over
# AF_NETLINK, which is allowed above. nft needs no capability beyond
# CAP_NET_ADMIN. Without nft, or with a kernel without nf_tables, no session
# opens: install the nftables package. The kernel loads the nf_tables,
# nft_chain_nat and nft_masq modules itself on first use, which
# ProtectKernelModules below does not stop; on a host that forbids module
# autoloading, list them in /etc/modules-load.d.

# /dev/net/tun and nothing else. PrivateDevices would hide it.
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw

# The file system is read-only apart from the state directory.
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateMounts=yes
ProtectProc=invisible

# ProtectKernelTunables and ProcSubset=pid are left off on purpose: both
# make /proc/sys read-only or hidden, and the helper writes
# /proc/sys/net/ipv{4,6}/conf/<interface>/ for the interface it creates. With
# an approved site interface it also turns on
# /proc/sys/net/ipv4/conf/<lan interface>/forwarding for each interface that
# routes an approved local network, and puts the old value back when the
# site interface closes.
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes

RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
KeyringMode=private
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

# The helper is small. These bound a bug, not normal use.
TasksMax=64
MemoryMax=128M
LimitNOFILE=256

[Install]
WantedBy=multi-user.target
`
