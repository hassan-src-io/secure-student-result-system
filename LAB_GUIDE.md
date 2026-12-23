# Lab guide: SQL injection, Nmap and Wireshark

Run these only against your own machine or virtual machines, never on college or public
systems. `--lab-v1` is insecure on purpose and refuses public addresses.

## Set-up

**One computer.** Use `127.0.0.1` as below. On Windows, install Nmap and Wireshark with
Npcap, and capture on **Adapter for loopback traffic capture**. On Linux capture on `lo`.

**Two VirtualBox VMs** (as in the proposal). Put both on the same host-only network.
If the server VM is `192.168.56.10`:

1. On the server: `python init_system.py --server-name 192.168.56.10`
2. Start the server with `--host 192.168.56.10`, and allow its ports in the VM's firewall.
3. Copy the project, plus only `tls_cert.pem` and `signing_public.pem`, to the other VM.
4. Connect with `python client.py --host 192.168.56.10 --cert tls_cert.pem --public-key signing_public.pem`
5. Replace `127.0.0.1` with `192.168.56.10` in the commands below.

Below, `python` means the one in `.venv`.

## 1. SQL injection

`python sql_injection_lab.py` shows v1 and v2 side by side. To attack over the network:

1. Start `python server.py --lab-v1`, then `python client.py --lab-v1`.
2. Choose `9`, then `s`, and enter `' OR '1'='1` as the student. Every result is returned.
3. Choose `9`, then `l`, with username `admin` and the same text as the password.
4. Stop both. Start `python server.py` and `python client.py`, choose `1`, and try the same
   login. It is refused, and the attempt appears in the admin's audit log.

## 2. Nmap

Before, with `python server.py --lab-v1` running:

```
nmap -sV -p 5000-5500 -oN nmap_before.txt 127.0.0.1
```

After, with that server stopped and `python server.py` running:

```
nmap -sV -p 5000-5500 -oN nmap_after.txt 127.0.0.1
nmap --script ssl-enum-ciphers -p 5443 127.0.0.1
```

Findings to confirm against your own output (other programs may add ports):

| Port | Before | After | Risk and action |
| --- | --- | --- | --- |
| 5000 | open | closed | Result service without encryption; replaced by TLS on 5443 |
| 5001 | open | closed | Simulated debug console; not needed, removed |
| 5002 | open | closed | Simulated backup service; not needed, removed |
| 5443 | closed | open | Result service over TLS 1.2 or newer; needed |

## 3. Wireshark

**Plain capture**

1. Start `python server.py --lab-v1` and begin capturing with the display filter `tcp.port == 5000`.
2. In `python client.py --lab-v1`, log in as a student and open **My results**.
3. Stop the capture, right-click a packet, then **Follow > TCP Stream**.
4. The username, password, ID number and marks are readable. Save as `plain.pcapng`.

**Encrypted capture**

1. Start `python server.py` and capture with the filter `tcp.port == 5443`.
2. Do the same steps in `python client.py`.
3. If the packets are listed only as TCP, use **Analyze > Decode As** and choose TLS for port 5443.
4. The stream shows the TLS handshake and then only *Application Data*. Save as `tls.pcapng`.

Annotate for the report: the `login` line with the password, and the `view_results` reply
with the marks, against the same moments in the encrypted capture.

## 4. Tampering

Do this on demo data. With the server stopped, change a mark directly in the database:

```
python -c "import sqlite3; c = sqlite3.connect('data/results.db'); c.execute('UPDATE results SET marks_enc = zeroblob(60) WHERE rowid = 1'); c.commit()"
```

Start the server, log in as admin and run **Integrity check of all results**. The row is
reported as TAMPERED, and signing that student's results is refused. The course's teacher
can enter the marks again to repair it.

For a result sheet: sign and save one from the admin menu, check it with
`python verify_sheet.py result_sheet_s.ahmed.json`, change one mark in a text editor, and
check it again.
