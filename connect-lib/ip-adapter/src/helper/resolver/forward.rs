use super::*;
use std::{
    net::{Ipv4Addr, SocketAddr},
    os::fd::AsRawFd,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpSocket, UdpSocket},
    task::JoinSet,
};

fn question(query: &[u8], suffix: &str) -> bool {
    if query.len() < 17 || query[2] & 0xf8 != 0 || query[4..6] != [0, 1] {
        return false;
    }
    let mut offset = 12;
    let mut labels = Vec::new();
    while let Some(&length) = query.get(offset) {
        offset += 1;
        if length == 0 {
            return offset + 4 <= query.len()
                && labels.iter().rev().zip(suffix.rsplit('.')).all(
                    |(label, suffix): (&&[u8], &str)| label.eq_ignore_ascii_case(suffix.as_bytes()),
                )
                && labels.len() >= suffix.split('.').count();
        }
        if length > 63 || offset + usize::from(length) > 266 {
            return false;
        }
        let Some(label) = query.get(offset..offset + usize::from(length)) else {
            return false;
        };
        labels.push(label);
        offset += usize::from(length);
    }
    false
}

fn pin(socket: &impl AsRawFd, index: u32) -> io::Result<()> {
    let index = i32::try_from(index).map_err(|_| invalid("invalid interface index"))?;
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
            (&raw const index).cast(),
            size_of::<i32>() as _,
        )
    } != 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn start(port: u16, index: u32, scope: Scope) -> io::Result<JoinHandle<()>> {
    let address = (Ipv4Addr::LOCALHOST, port);
    let udp = std::net::UdpSocket::bind(address)?;
    udp.set_nonblocking(true)?;
    let tcp = std::net::TcpListener::bind(address)?;
    tcp.set_nonblocking(true)?;
    let udp = Arc::new(UdpSocket::from_std(udp)?);
    let tcp = TcpListener::from_std(tcp)?;
    let remote = SocketAddr::new(scope.host.into(), 53);
    let suffix = Arc::new(scope.suffix);
    Ok(tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        let mut packet = vec![0; 65535];
        loop {
            tokio::select! {
                _=tasks.join_next(),if !tasks.is_empty()=>{},
                result=udp.recv_from(&mut packet),if tasks.len()<32=>{
                    let Ok((length,client))=result else{break}; if !client.ip().is_loopback() || !question(&packet[..length],&suffix){continue;}
                    let query=packet[..length].to_vec();let listener=udp.clone();
                    tasks.spawn(async move {let _=tokio::time::timeout(Duration::from_secs(3),async {
                        let upstream=UdpSocket::bind((Ipv6Addr::UNSPECIFIED,0)).await?;pin(&upstream,index)?;upstream.connect(remote).await?;
                        upstream.send(&query).await?;let mut reply=vec![0;65535];let count=upstream.recv(&mut reply).await?;
                        if count>=12 && reply[..2]==query[..2] && reply[2]&0x80!=0 {listener.send_to(&reply[..count],client).await?;}Ok::<_,io::Error>(())}).await;});
                },
                result=tcp.accept(),if tasks.len()<32=>{
                    let Ok((mut client,addr))=result else{break};if !addr.ip().is_loopback(){continue;}
                    let suffix=suffix.clone();tasks.spawn(async move {let _=tokio::time::timeout(Duration::from_secs(3),async {
                        let length=client.read_u16().await?;let mut query=vec![0;usize::from(length)];client.read_exact(&mut query).await?;
                        if !question(&query,&suffix){return Ok(());}
                        let socket=TcpSocket::new_v6()?;pin(&socket,index)?;let mut upstream=socket.connect(remote).await?;
                        upstream.write_u16(length).await?;upstream.write_all(&query).await?;let length=upstream.read_u16().await?;
                        let mut reply=vec![0;usize::from(length)];upstream.read_exact(&mut reply).await?;
                        if length>=12 && reply[..2]==query[..2] && reply[2]&0x80!=0 {client.write_u16(length).await?;client.write_all(&reply).await?;}Ok::<_,io::Error>(())}).await;});
                },
            }
        }
    }))
}
