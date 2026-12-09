// Package site carries IPv4 traffic for the hosts behind a Connector over a
// managed gateway attachment, which carries only IPv6.
//
// The gateway routes a whole /96 to the Connector's session. The first
// address in it is the Connector itself and stays on the kernel interface.
// Every other address stands for the IPv4 host in its last 32 bits. Two
// features are built on that mapping.
//
// LAN forwarding lets the project network reach hosts behind this Connector.
// A packet for a mapped address never reaches the kernel. A [Plan] checks it,
// and a [LAN] forwarder opens the flow again from an ordinary socket, so the
// host sees the Connector machine's own LAN address and needs no route back.
// It needs no privilege. This package forwards UDP itself. TCP needs a
// userspace TCP stack and is left behind the [SegmentHandler] seam.
//
// Site-to-site routing lets hosts behind this Connector open connections to
// hosts behind another one. The LAN routes the other site's IPv4 network to
// this machine, the kernel forwards the packet into a second, IPv4 interface
// described by [Interface], and a [Translator] rewrites it into IPv6 between
// the two mapped addresses. Answers are rewritten back only when they belong
// to a flow a LAN host opened.
//
// A [Router] is a connect.Device that puts these between the tunnel and the
// kernel interfaces. The privileged part, opening the IPv4 interface with its
// address and routes, is described as data by [Setup] and performed by a
// [Helper], which this package does not implement.
package site
