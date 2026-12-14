# Running the tool-runner under gVisor

The tool-runner executes tool code, so it is the container most worth sandboxing
(ARCHITECTURE 3.4). [gVisor](https://gvisor.dev) gives it its own user-space kernel
(`runsc`), so a bug in a tool cannot talk to the host kernel directly.

`make up` checks whether Docker knows the `runsc` runtime:

- **found:** tool-runner starts with `runtime: runsc`;
- **not found:** it prints a warning and uses the hardened runc config instead
  (read-only root filesystem, non-root user, `cap_drop: ALL`, `no-new-privileges`,
  internal network only, memory limit). Everything still works.

## Install on Ubuntu

```bash
sudo apt-get update && sudo apt-get install -y apt-transport-https ca-certificates curl gnupg
curl -fsSL https://gvisor.dev/archive.key | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
  | sudo tee /etc/apt/sources.list.d/gvisor.list > /dev/null
sudo apt-get update && sudo apt-get install -y runsc
sudo runsc install            # adds "runsc" to /etc/docker/daemon.json
sudo systemctl restart docker
```

Check and restart the stack:

```bash
make gvisor-check             # "gVisor (runsc) found ..."
make down && make up
docker inspect warden-tool-runner-1 --format '{{.HostConfig.Runtime}}'   # runsc
```

Docker must be the apt package (docker-ce), not the Snap: the Snap's confinement does not
work with extra runtimes or with `no-new-privileges`.
