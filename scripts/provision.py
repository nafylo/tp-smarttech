#!/usr/bin/env python3
"""Lit la matrice YAML, cree/met a jour groupes, utilisateurs, comptes Samba, dossiers et smb.conf."""
import getpass, grp, os, pwd, shutil, subprocess, sys
import yaml

SPEC = sys.argv[1] if len(sys.argv) > 1 else "spec/matrice-droits.yaml"
IFACE, SRV_IP, NET = "ens37", "172.16.242.10", "172.16.242.0/24"
CONF_REPO, CONF_SYS = "conf/smb.conf", "/etc/samba/smb.conf"

def run(cmd, inp=None):
    return subprocess.run(cmd, input=inp, text=True, capture_output=True, check=True).stdout

spec = yaml.safe_load(open(SPEC))

for g in spec["groups"]:
    try:
        grp.getgrnam(g)
    except KeyError:
        run(["groupadd", g]); print("groupe cree :", g)

existing = {l.split(":")[0] for l in run(["pdbedit", "-L"]).splitlines() if l}
for u, d in spec["users"].items():
    try:
        pwd.getpwnam(u)
    except KeyError:
        run(["useradd", "-m", "-s", "/usr/sbin/nologin", u]); print("utilisateur cree :", u)
    run(["usermod", "-aG", ",".join(d["groups"]), u])
    if u not in existing:
        p = os.environ.get(f"SMB_PASS_{u.upper()}") or getpass.getpass(f"Mot de passe Samba pour {u} : ")
        run(["smbpasswd", "-s", "-a", u], inp=f"{p}\n{p}\n"); print("compte Samba cree :", u)
    run(["smbpasswd", "-e", u])

for name, d in spec["shares"].items():
    if "path" in d:
        os.makedirs(d["path"], exist_ok=True)
        run(["chgrp", d["group"], d["path"]])
        run(["chmod", "2770", d["path"]])

GLOBAL = f"""[global]
   workgroup = GLSI
   server string = SMARTTECH srv
   security = user
   interfaces = 127.0.0.1 {SRV_IP}/24 {IFACE}
   bind interfaces only = yes
   hosts allow = {NET} 127.0.0.1
   hosts deny = ALL
   smb ports = 445
   disable netbios = yes
   server min protocol = SMB3
   server signing = mandatory
   client signing = mandatory
   ntlm auth = ntlmv2-only
   server smb encrypt = desired
   map to guest = never
   restrict anonymous = 2
   log file = /var/log/samba/log.%m
"""
sections = []
for name, d in spec["shares"].items():
    if name == "homes":
        sections.append("[homes]\n   comment = Dossiers personnels\n   browseable = no\n   read only = no\n"
                        "   valid users = %S\n   create mask = 0600\n   directory mask = 0700\n   guest ok = no\n")
        continue
    acc = d["access"]
    valid = [u for u, r in acc.items() if r in ("r", "rw")]
    writers = [u for u, r in acc.items() if r == "rw"]
    s = (f"[{name}]\n   path = {d['path']}\n   valid users = {' '.join(valid)}\n   read only = yes\n"
         f"   write list = {' '.join(writers)}\n   force group = {d['group']}\n"
         f"   create mask = 0660\n   directory mask = 2770\n   guest ok = no\n")
    if d.get("encrypt"):
        s += "   smb encrypt = required\n"
    sections.append(s)
conf = GLOBAL + "\n" + "\n".join(sections)

open(CONF_REPO, "w").write(conf)
run(["testparm", "-s", CONF_REPO])
old = open(CONF_SYS).read() if os.path.exists(CONF_SYS) else ""
if old != conf:
    shutil.copy(CONF_REPO, CONF_SYS)
    run(["systemctl", "restart", "smbd"])
    print("smb.conf mis a jour, smbd redemarre")
else:
    print("smb.conf inchange")
print("provision OK")
