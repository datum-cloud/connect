// Package site carries IPv4 traffic for the hosts behind a Connector over a
// managed gateway attachment, which carries only IPv6.
//
// The gateway routes a whole /96 to the Connector's session. The first
// address in it is the Connector itself and stays on the kernel interface.
// Every other address stands for the IPv4 host in its last 32 bits. Two
// features are built on that mapping.
//
// LAN forwarding lets the project network reach hosts behind this Connector.
// A packet for a mapped address never reaches the kernel as it is. A [Plan]
// checks it, and a [NAT] translates it to IPv4, from the site peer address
// 192.0.0.1 and a port of its own, and writes it to a second, IPv4
// interface described by [Interface]. The kernel forwards it to the LAN and
// masquerades it, so the host sees the Connector machine's own LAN address
// and needs no route back. The answer comes back the same way. It carries
// TCP, UDP, ICMP echo and the ICMP errors about them.
//
// Site-to-site routing lets hosts behind this Connector open connections to
// hosts behind another one. The LAN routes the other site's IPv4 network to
// this machine, the kernel forwards the packet into the same IPv4
// interface, and a [Translator] rewrites it into IPv6 between
// the two mapped addresses. Answers are rewritten back only when they belong
// to a flow a LAN host opened.
//
// A [Router] is a connect.Device that puts these between the tunnel and the
// kernel interfaces. The privileged part is described as data by [Setup]:
// the IPv4 interface with its address and routes, the forwarding settings,
// and one nftables table. A [Helper] performs it, and this package does not
// implement one: the root helper in internal/helper derives the Setup from
// an approved Interface. The site router role is for Linux. The package
// makes no system calls and builds everywhere.
package site
