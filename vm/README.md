# VM / OVA -- Incident Capture

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- no Docker. This box
has **no live target**: `remote-provision.sh` runs the exact same
`generate_pcap.py` this box's Docker build uses (real `python3-scapy`,
not a different implementation) to produce `incident-capture.pcap` and
`asset-inventory.txt`, then serves both as plain static files over
nginx. There is nothing to attack, scan, or exploit on this VM --
every flag comes from analysing those two files.

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

## Layout

```
vm/
    images/            base cloud image (symlinked to the shared cache, gitignored)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    scripts/
        box.sh                full build in one command (create -> boot
                               -> provision -> verify -> export -> OVA)
        create-disk.sh         build the disk + seed from the base image
        boot-vm.sh             start the VM (host-only networking)
        stop-vm.sh             clean shutdown
        provision.sh           (host) deploy the challenge via SSH
        remote-provision.sh    (runs inside the VM) generates the
                               artifacts and wires up nginx -- a direct
                               native translation of docker/entrypoint.sh
        verify_artifacts.py    shared forensic-extraction core (same
                               file used standalone in Docker-build
                               testing) -- runs the real tshark
                               technique for every flag
        verify.sh               downloads the served artifacts, runs
                               verify_artifacts.py against them on the
                               guest, and checks every result against
                               the HMAC-derived expected flag
        export-vm.sh            snapshot + flatten to a standalone qcow2
        export-ova.sh            package that into a standard OVA
```

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Or run the individual steps by hand (same sequence `box.sh` runs):
`create-disk.sh` -> `boot-vm.sh` -> `provision.sh` -> `verify.sh` ->
`export-vm.sh` -> `export-ova.sh`.

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree -- this matters more than usual on a forensics box,
since the raw pcap/artifact files themselves are exactly the kind of
thing that could accidentally leak a flag in cleartext if the
generator weren't careful (see `docker/generate_pcap.py`'s own
encoding/splitting choices per flag).

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait for boot, then browse to the VM's IP on port 80 to pull
`incident-capture.pcap` and `asset-inventory.txt` -- there is no SSH
access for players, no login, and nothing else running. Analyse the
two files locally with Wireshark/tshark.
