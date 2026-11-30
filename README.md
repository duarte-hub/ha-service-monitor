# Farol

A lightweight Docker container that monitors Home Assistant add-ons and network devices, with a live web dashboard and email/push alerts.

## Features

- Monitors HA add-ons (Z-Wave JS UI, Zigbee2MQTT, Mosquitto) and network devices
- Live web dashboard on port `9099`
- Email and push notification alerts when something goes down or recovers
- Configurable polling intervals per service type
- Fully configured via environment variables or the built-in settings UI

## Quick start

```bash
# edit docker-compose.yml / .env with your values
docker compose up -d
```

Open `http://<host>:9099` in your browser.

## mDNS names

The Dashboard's mDNS name column is filled from device announcements and a search every 5 minutes. Multicast needs the container on the host network: set `network_mode: host` in Compose and remove the `ports:` section (in Unraid, set Network Type to Host). Farol then listens on the host's port 9099. mDNS stays within one network or VLAN unless your router or access points forward it.

## Aruba Instant

Farol can read the Wi-Fi client list (access point and SSID) from an Aruba Instant virtual controller. Enable the controller's REST API (`configure terminal`, `allow-rest-api`, `end`, `commit apply`), then enter its address and login under Settings → Connections. Once set, SNMP is only used for switches. The controller's certificate fingerprint is saved on first use; changing the address clears the saved password. The controller settings are not synced, so enter them on each instance.

## Security

- **No login:** anyone who can reach port `9099` can view and change everything, so only run Farol on a network you trust. Requests that other websites make through your browser are blocked.
- **Hostnames:** IP addresses, single-word names and `.local`, `.lan`, `.home.arpa` and `.internal` names work. List any other hostname (such as a reverse proxy domain) in `ALLOWED_HOSTS`.
- **Home Assistant iframe:** Farol can be embedded by the address in `HA_URL` and by `http://homeassistant.local:8123`. If you open Home Assistant at another address, add it to `FRAME_ANCESTORS` (for example `http://ha.lan:8123`). An HTTPS Home Assistant page can't embed Farol over plain HTTP.
- **Sync:** set the same long random sync key on both instances (Settings → Sync, or `SYNC_KEY`).
- **Network:** Farol serves plain HTTP, so keep it on a trusted network or put it behind a reverse proxy that adds HTTPS and a login. It can control switch ports and, if the Docker socket is mounted, the Docker host. Do not expose it to the internet.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `HA_URL` | `http://192.168.0.20:8123` | Home Assistant base URL |
| `HA_TOKEN` | _(required)_ | Long-lived HA access token |
| `POLL_INTERVAL` | `30` | Seconds between device ping checks |
| `HA_POLL_INTERVAL` | `30` | Seconds between HA add-on checks |

All options can also be set in the Settings UI and are persisted to `/data/monitor_config.json`.

## Docker

```bash
docker build -t farol .
docker run -e HA_TOKEN=<token> -p 9099:9099 farol
```

## Requirements

- Python 3.12+
- See `requirements.txt` (`flask`, `requests`, `websocket-client`, `waitress`)
