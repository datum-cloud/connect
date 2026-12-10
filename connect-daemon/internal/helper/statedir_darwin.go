package helper

// stateDirPrefix starts each user's state directory. macOS keeps system
// daemons' state under /var/db. The path is spelled through /private
// because /var is a symbolic link there, and the helper refuses a state
// directory reached through one.
const stateDirPrefix = "/private/var/db/datum-connect-network-"
