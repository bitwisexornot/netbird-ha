<!-- README.md|infrastructure_files/native/time-sync/README.md|rev 4.1.0 -->
# Host clock commissioning

Run this optional installer once per fresh host before activating any NetBranch component or enrolling a key. Use a site-maintained time authority reachable without the overlay. On a shared host, designate one operator to manage the operating system clock for every service. If an existing operator already provides verified time, use their commissioning and monitoring procedure. Do not run a second clock installer.

Install the distribution's `systemd-timesyncd` on Debian 13 or use the distribution's `chrony` on Ubuntu 26.04. These daemons run as system services and restart on boot. Review the selected package and pre-existing systemd configuration before installation. The host needs Python 3.11 or later, root privileges, a kernel clock the service can discipline and UDP 123 egress to each approved server. Permit return traffic. Configure this path in the host firewall first. Disable time injection from DHCP and any competing agent, including hypervisor periodic resets, before starting the test.

## Operator settings

Create `/etc/netbranch/time-sync.json` as root, mode 0600. The parent path must be root-owned and protected from group or other writes. Use a regular file with one link. Supply one to eight unique canonical unicast IP literals. Choose independent trusted sources on a protected LAN. Four or more independently administered servers help detect outliers. Replace these documentation addresses before use.

```json
{
  "daemon": "systemd-timesyncd",
  "servers": ["192.0.2.123", "192.0.2.124"],
  "unmask": false
}
```

Set `daemon` to `chrony` for Ubuntu. Set `unmask` true only when commissioning authorizes removal of a previous administrative mask. A managed clock can step during initial synchronization. Keep authentication, readers and data services stopped during that step. Protect long-lived operations from backward movement using their own monotonic bounds.

From the source root, run the following commands.

```sh
sudo python3 -IB infrastructure_files/native/time-sync/install.py install
sudo python3 -IB infrastructure_files/native/time-sync/install.py check
```

The installer checks the existing service, rejects another active time service and uses an exclusive commissioning lock. A conflicting site policy stops installation. It enables and restarts the requested distribution service, then waits for selection of an enrolled source. Use `check` for repeat verification without a restart. Failure leaves authorization uncommissioned. Review `journalctl -b -u systemd-timesyncd` or `journalctl -b -u chrony`, the firewall, selected sources and clock offsets. The script never injects a local timestamp or changes a signed deadline.

If a site operator already controls the same daemon, create the matching protected profile and use the following command in place of `install` and `check`. It verifies live service and source selection without claiming, reconfiguring or restarting the daemon. Verify the site operator's own persistent configuration separately.

```sh
sudo python3 -IB infrastructure_files/native/time-sync/install.py shared
```

Check the clock before commissioning [a direct TLS service](../SERVICE_FRONTS.md). A large correction on a live host can invalidate an approval and terminate connections. Review its service journal after restoring time.

## Files and evidence

- The selected service has an address restriction at `/etc/systemd/system/<daemon>.service.d/99-site-clock.conf`. Verify cgroup packet filtering support separately. Retain the explicit firewall rule even where systemd supports this option.
- `systemd-timesyncd` gets `/etc/systemd/timesyncd.conf.d/99-site-clock.conf` with the approved list and an empty fallback. The check rejects link, runtime and fallback sources and verifies the selected address and kernel synchronization. Use `timedatectl show-timesync` and `timedatectl timesync-status`.
- For chrony, `/etc/chrony/netbranch-clock.conf` is bound read-only over the package's default configuration inside the service. No public pool, copied DHCP source or inbound NTP server is configured. Check the exact inventory and selected source with `chronyc -n sources` and the current offset with `chronyc -n tracking`. Keep the default service entry point and reject any additional configuration source in local overrides.

This restricted profile uses conventional NTP with fixed addresses. IP pinning and packet filters alone cannot authenticate a time source. Use an independently protected, authenticated site service where required. Do not replace a deployment's NTS policy with this profile. A selected source is one prerequisite. Verify the actual offset and uncertainty on all replicas against the approved clock margin before admission. Recheck after a power cut, suspend, failover or credential rotation.

For isolated QEMU, provide a dedicated time server on the private bridge and permit its address in each guest. An isolated time server disciplined to the lab clock can demonstrate relative agreement and service recovery. It does not establish externally certified UTC. Record the server identity, stratum, measured offset, delay, sample time and host observation window. Never update the signed history to compensate for clock error.
