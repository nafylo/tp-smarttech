#!/usr/bin/env python3
"""Tests de recette, a lancer depuis cli-linux. Les tests de droits sont generes depuis le YAML."""
import getpass, os, subprocess, sys
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
spec = yaml.safe_load(open(os.path.join(HERE, "..", "spec", "matrice-droits.yaml")))
D, SRV = "glsi.lan", "srv.glsi.lan"
SRV_IP, CLI_IP, WIN_IP, DNS_IP = "172.16.242.10", "172.16.242.50", "172.16.242.20", "172.16.242.10"
SSH_USER = os.environ.get("SSH_USER", "mediguard")
fails = 0

def check(name, ok, detail=""):
    global fails
    print(("OK   " if ok else "FAIL ") + name + ("" if ok else f"   -> {detail[:150]}"))
    fails += 0 if ok else 1

def sh(cmd, env=None):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, env=env, timeout=40)
    return r.returncode, (r.stdout + r.stderr).strip()

_pw = {}
def pw(u):
    if u not in _pw:
        _pw[u] = os.environ.get(f"SMB_PASS_{u.upper()}") or getpass.getpass(f"Mot de passe Samba de {u} : ")
    return _pw[u]

def smb(share, user, cmd, extra=()):
    env = dict(os.environ, PASSWD=pw(user))
    rc, out = sh(["smbclient", f"//{SRV}/{share}", "-U", user, *extra, "-c", cmd], env=env)
    return rc == 0 and "NT_STATUS" not in out, out

open("/tmp/tp_test.txt", "w").write("test\n")

print("== DHCP ==")
_, o = sh("ip -4 -br addr show")
check(f"adresse recue {CLI_IP}", CLI_IP in o, o)
_, o = sh("resolvectl status")
check(f"DNS recu {DNS_IP}", DNS_IP in o, o)
check(f"domaine recu {D}", D in o, o)

print("== DNS ==")
for n, e in [("srv", SRV_IP), ("pc-win", WIN_IP), ("cli-linux", CLI_IP), ("fichiers", SRV_IP), ("bureau", SRV_IP)]:
    _, o = sh(["dig", "+short", f"{n}.{D}"])
    check(f"{n}.{D} -> {e}", e in o.split(), o)
for ip, e in [(SRV_IP, f"srv.{D}."), (CLI_IP, f"cli-linux.{D}."), (WIN_IP, f"pc-win.{D}.")]:
    _, o = sh(["dig", "+short", "-x", ip])
    check(f"inverse {ip} -> {e}", e in o.split(), o)

print("== SSH ==")
base = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", f"{SSH_USER}@{SRV}", "true"]
rc, o = sh(base[:3] + ["-o", "PasswordAuthentication=no"] + base[3:])
check("SSH par cle", rc == 0, o)
rc, o = sh(base[:3] + ["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password"] + base[3:])
check("SSH par mot de passe refuse", rc != 0 and "Permission denied" in o, o)

print("== PORTS ==")
for p in (22, 445, 3389, 6080):
    rc, _ = sh(["nc", "-z", "-w3", SRV_IP, str(p)]); check(f"port {p} ouvert", rc == 0)
for p in (139, 5901):
    rc, _ = sh(["nc", "-z", "-w3", SRV_IP, str(p)]); check(f"port {p} ferme", rc != 0)

print("== MATRICE DES DROITS (generee depuis le YAML) ==")
users = list(spec["users"])
for share, d in spec["shares"].items():
    for u in users:
        if share == "homes":
            target, right = u, "rw"
        else:
            target, right = share, d["access"].get(u, "none")
        label = f"{u} sur {target} ({right})"
        if right == "rw":
            ok, o = smb(target, u, f"put /tmp/tp_test.txt tp_{u}.txt; del tp_{u}.txt")
            check(label + " lecture+ecriture", ok, o)
        elif right == "r":
            ok, o = smb(target, u, "ls"); check(label + " lecture", ok, o)
            ok, o = smb(target, u, f"put /tmp/tp_test.txt tp_{u}.txt")
            check(label + " ecriture refusee", not ok, o)
        else:
            ok, o = smb(target, u, "ls"); check(label + " acces refuse", not ok, o)
    if share == "homes":
        for u in users:
            for other in users:
                if other != u:
                    ok, o = smb(other, u, "ls")
                    check(f"{u} sur le home de {other} refuse", not ok, o)

print("== INVITE ==")
rc, o = sh(["smbclient", "-N", "-L", SRV]); check("liste anonyme refusee", rc != 0, o)
rc, o = sh(["smbclient", f"//{SRV}/projets", "-N", "-c", "ls"]); check("projets sans compte refuse", rc != 0, o)
rc, o = sh(["smbclient", f"//{SRV}/projets", "-U", "guest%", "-c", "ls"]); check("compte guest refuse", rc != 0, o)

print("== PROTOCOLE / CHIFFREMENT ==")
first = next(iter(spec["users"]))
ok, o = smb("projets", first, "ls", ("-m", "NT1")); check("SMB1 refuse", not ok, o)
enc = spec["shares"]["direction"]
who = next(u for u, r in enc["access"].items() if r in ("r", "rw"))
ok, o = smb("direction", who, "ls"); check("direction accessible", ok, o)
rc, o = sh("ssh -o BatchMode=yes mediguard@srv.glsi.lan 'testparm -s 2>/dev/null'")
sect = o.split("[direction]")[-1].split("[")[0] if "[direction]" in o else ""
check("direction impose le chiffrement (smb encrypt = required)", "smb encrypt = required" in sect, o[:150])

print("== MONTAGE WINDOWS ==")
rc, o = sh("ls /mnt/direction > /dev/null && findmnt -n -t cifs /mnt/direction")
check("montage CIFS /mnt/direction", rc == 0, o)
rc, o = sh("touch /mnt/direction/.tp && rm /mnt/direction/.tp")
check("ecriture sur le partage Windows", rc == 0, o)

print(f"\n{'TOUT EST OK' if fails == 0 else str(fails) + ' TEST(S) EN ECHEC'}")
sys.exit(1 if fails else 0)
