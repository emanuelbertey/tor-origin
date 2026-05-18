# Tor Podman/Docker Image

This image tracks the [Tor](https://gitlab.torproject.org/tpo/core/tor) repository.
It automatically builds tags and branches based off of upstream tags and branches.

The container is **rootless** and contains **only the necessary runtime pieces** to execute `tor`.
It does not contain a shell, package manager, or other utilities.

---

## Which tag should you use?

- **Production:** use the most recent **tagged release** (e.g. `0.4.8.18`). Tagged versions are immutable.
- **Stable:** use the `stable` tag. This always points to the most recent Tor release, updated automatically when a new version is tagged upstream.
- **Development:** use the rolling `main` tag. This updates on each upstream commit to `main`.

---

## Getting the image

Pull the stable release:

```sh
podman pull containers.torproject.org/tpo/core/tor/tor:stable
```

Pull a specific version:

```sh
podman pull containers.torproject.org/tpo/core/tor/tor:[TAG]
```

You can browse available versions in the
[container registry](https://gitlab.torproject.org/tpo/tor/core/container_registry).

---

## Building the image yourself

Clone this repository and run:

```sh
podman build --build-arg BRANCH=tor-0.4.8.18 -t tor:0.4.8.18 .
```

Replace the `BRANCH` argument with the upstream branch or tag you want to build.

---

## How to use this image

By default, the container starts Tor with no `torrc`, thus using the defaults.

### Pass arguments
You can pass arguments in, for example to enable the SocksPort:

```sh
podman run -d --name tor -p 9050:9050 \
  containers.torproject.org/tpo/core/tor/tor:stable \
  --SocksPort 0.0.0.0:9050
```

### Custom configuration

If you want to provide your own `torrc`, mount it and tell Tor to use it:

```sh
podman run -d --name tor \
  -v $(pwd)/torrc:/etc/tor/torrc:ro \
  containers.torproject.org/tpo/tor/core/tor:stable \
  -f /etc/tor/torrc
```

For help writing a `torrc`, see the
[relay setup guide](https://community.torproject.org/relay/setup/).

### Logging

Logs are written to **stdout**. To view them:

```sh
podman logs tor
```

---

## Important notes

- This image is built `FROM scratch`. It contains **only Tor and its shared libraries**.
  There is no `ls`, `bash`, or other utilities. To check the Tor binary directly:

- To persist Tor state (keys, data directory), mount a volume:

  ```sh
  podman run -d --name tor -p 9050:9050 \
    -v tor-data:/var/lib/tor \
    containers.torproject.org/micah/tor-package:stable
  ```
