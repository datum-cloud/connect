# Getting started

This walkthrough connects a device to a Datum project and joins one of the
project's VPC networks.

## Before you begin

You need:

- a supported macOS or Linux host (Connect does not support Windows yet);
- `datumctl` signed in to a Datum environment and project;
- the trusted Connect plugin;
- a project network with a managed gateway, from your administrator; and
- an administrator password on this device for the first join.

Follow [Install the preview](../INSTALL.txt) if the plugin is not installed.
Interactive `up` and `join` guide daemon installation and first enrollment.
Scripts, JSON/YAML output, explicit daemon tokens, custom daemon URLs, and
root sessions must run explicit setup and `up` first.

## 1. Connect the device

```sh
datumctl connect up
```

Complete any prompts for installation, login, project selection, or first
enrollment. The result includes the device's Connector name.

## 2. Join a network

Replace `NETWORK` with the network your administrator named:

```sh
datumctl connect join NETWORK
```

The first join shows the networking policy it asks for and requests an
administrator password once to install the network helper. Later joins of
networks inside that policy do not prompt.

Check the attachment at any time:

```sh
datumctl connect status
```

Reach a workload in the VPC by its address. The VPC firewall still controls
which workloads accept the traffic.

## 3. Clean up

Leave the network. The binding stays in the project, so a later join reuses it:

```sh
datumctl connect leave NETWORK
```

Disconnect the project:

```sh
datumctl connect down
```

These commands do not stop the Connect daemon.

## Next steps

- Choose a gateway, route between sites, and troubleshoot with
  [Project network access](project-network-access.md).
