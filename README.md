# Host It Anyware

Host It Anyware turns a Windows or Linux computer into a personal file server for your local network. Flask serves the interface and file transfers over HTTP. SQLite stores accounts, sessions, configuration, and activity logs. Uploaded files live on disk.

## Install and start

Use Python 3.11 or newer. Extract the ZIP into a directory where your account can write. Open a terminal in that directory.

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py admin myadmin
.\.venv\Scripts\python.exe app.py
```

### Linux

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py admin myadmin
.venv/bin/python app.py
```

The local console command creates an administrator and asks for a password without echoing it. If the username already exists, it promotes that account and revokes its existing sessions. The website's **Create an account** form always creates regular users. New passwords must be 10 to 256 characters. Existing passwords remain valid.

To create a **Server** account or give an existing user that rank, run `python app.py admin myserver --role server` from your virtual environment. Server accounts have administrator access and can assign the Server rank or manage other Server accounts.

Open the printed URL. Stop the server with Ctrl+C.

### Connect a phone or another computer

Join the same Wi-Fi or Ethernet subnet as the server. The default port is **8000**. If exactly one active interface has a private IPv4 address, the server selects it automatically. If there are multiple private interfaces or none, the server starts on loopback. To pick the LAN interface explicitly, run the equivalent of the following using your real private IPv4 address and virtual environment:

```sh
python app.py --host 192.168.1.25 --port 8000
```

On a LAN launch, the server advertises **http://hostitanyware.local:8000** by default. Use **http://192.168.1.25:8000** with your actual IP if the client or router does not support multicast DNS. Use `--hostname another-name` for a custom name or `--no-mdns` to disable hostname discovery. Use `--host 127.0.0.1` to restrict access to the computer running the server.

The server accepts connections from the selected private IPv4 subnet and validates the HTTP host. If your host firewall blocks other devices, allow TCP 8000 only on the private network and local subnet. mDNS uses multicast UDP 5353. Use the application on a trusted LAN because plain HTTP does not encrypt credentials or files in transit. Keep router port forwarding, public reverse proxies, and public tunnels disabled.

## Using the server

- **My files** opens your personal UUID directory. Inside any folder you can upload, create a subfolder, download, rename, move, and delete. Choose several files on the upload page to send them with one click and track overall progress. Files with conflicting names are reported individually while other files can finish. Downloads support HTTP byte ranges.
- **Manage** opens a file or folder's actions. For a move, enter a destination relative to the current storage area's root, for example `Photos/2026`. Use a blank destination for its root. To delete a folder and everything in it, tick the confirmation box and submit.
- To delete several files in one folder, select their checkboxes, confirm the deletion, and choose **Delete selected files**.
- **Administration** displays disk, CPU, memory, active sessions, recently connected users, registered accounts, and activity. Active sessions are unexpired sign-ins. The connection count shows distinct users active in the last two minutes, including heartbeats from visible pages. Sessions expire 12 hours after sign-in. Administrators can also see server uptime, the listening IPv4 address, mDNS status, Python and SQLite versions, and per-location drive capacity in **Overview** and **Administration**.
- In **Administration → Registered users → Manage**, change a user’s rank or revoke their sessions to sign them out on all devices. Rank changes revoke their sessions too. A Server account is required to assign the Server rank or manage another Server account. You cannot change your own rank or remove the last account with administrator access.
- **All server files** lets administrators browse and download or delete contents in any UUID or shared directory. The registered-user list provides direct links. Deleting an account requires typing its username. Its sessions end immediately and its files stay in the UUID directory, listed as unassigned storage. Administrators can manage other accounts and cannot change or delete their own from the dashboard.
- The **open shared folder** is off initially. An administrator can enable it from the dashboard so any authenticated user can manage its files. Disabling it preserves its contents.
- In **Administration → Manage group shares**, create named spaces, select members, and optionally set a password. Members open their spaces from **Group shares**. A password-protected space stays unlocked for that sign-in, until an administrator changes the password or removes the member. Administrators can inspect files in **All server files**. Removing a group share closes member access and keeps its files on disk.
- In **Administration → Registered users → Manage**, set a user's personal storage quota in MiB or leave it blank for unlimited storage. The sum includes personal files in all active storage locations. Shared files have no per-user quota. Lowering the limit preserves existing files.

### Storage, backups, and transfer limits

The default file root is `storage/`. Use a dedicated local volume such as NTFS on Windows or ext4 on Linux. The operating-system account running the service should control that directory and `instance/`. Run a single server process per storage root and database. Links, junctions, linked files, and special entries are excluded from the file manager. Files with Windows-incompatible names need to be renamed locally before the app can display them.

To change the root in **Administration → Primary storage directory**, create a new empty directory outside the application and database directories. Use **Browse server** to pick it, or enter its absolute path, then save. Stop the server, copy the UUID directories, any `group-…/` directories, and any `shared/` directory to the new location, and restart. Leave the old copy in place until you verify the new one. To override the location at launch, set the `HOSTIT_STORAGE` environment variable to an existing absolute directory. Use `HOSTIT_INSTANCE` to override the directory containing SQLite.

Use **Administration → Additional storage locations** to add named directories on other drives. The directory picker and manual path entry are available here too. Each path must be an existing absolute directory separate from the primary and other locations. Connect the configured drives before starting the server. After restarting, use **Storage location** in the file browser to choose which directory to browse or upload to. Removing a location from configuration takes effect after restart and keeps its files on disk.

Uploads default to a **20 GiB** per-file limit. Set `--max-upload-gib` when launching to change it. The browser sends files in sequence to keep temporary disk usage bounded by the current file. Allow room for the uploaded file and the HTTP server's temporary copy. Without JavaScript the form accepts up to 100 files per submission. Keep their combined size under the configured limit and allow room for another temporary copy. Overwrites are refused, including collisions between concurrent uploads. Moving between separate storage areas or across mounted filesystems is unsupported. A case-only rename on a case-insensitive filesystem may require an intermediate name. Interrupted uploads are temporary and cannot be resumed.

Stop the server before backing up `instance/` and every active storage root. Restore them together to retain the account-to-directory mapping. Keep those files private because the database includes password hashes and the session signing key. If a filesystem error interrupts final removal of an already-confirmed folder deletion, the server log identifies the remaining directory under `.hostit-staging/`.

## Upgrade an existing installation

1. Stop the old server and back up its `instance/` and `storage/` directories.
2. Install the updated source and dependencies. If using a new project directory, copy the old `instance/storage.db` and `storage/` contents into it before first launch. Preserve the UUID directory names. The ZIP includes source files only.
3. Start the server. It automatically creates any missing SQLite tables, including those for quotas, storage locations, group shares, membership, and session unlocks. It preserves existing user rows, UUIDs, role numbers, password hashes, and the legacy `file` table. Existing files are read from the filesystem. Sign in again after the upgrade.
4. Existing role `1` accounts are administrators. Existing role `2` accounts are **Server** accounts and now have administrator access. If there is no privileged account, use the console command above.

## Project layout

```text
Host It Anyware/
├── app.py                  HTTP routes, app factory, CLI launcher
├── database.py             SQLAlchemy extension
├── models.py               SQLite models
├── services/
│   ├── accounts.py         Sessions, CSRF, login limits, audit helpers
│   ├── network.py          IPv4 interface selection and mDNS
│   ├── shares.py           Group membership and file access
│   └── storage.py          Filesystem operations
├── static/
│   ├── css/                Authentication and workspace styles
│   └── js/                 Upload progress, status refresh, and directory picker
├── templates/              Jinja pages and shared components
├── tests/                  Regression suite
├── requirements.txt
├── todo
└── README.md
```

The server creates `instance/` and `storage/` as needed. Running the source from an existing checkout keeps those directories in place.

## Changes and verification

This update connects the existing file manager to the storage service, adds nested folder and transfer workflows, and consolidates the dark navy layouts. It replaces the old session key with a persistent random signing key and adds scrypt password hashing for new accounts, CSRF validation, login throttling, and server-side session revocation. Administration uses live OS metrics and low-frequency HTTP polling for presence and status. File transfers and monitoring use standard HTTP, so Flask-SocketIO is unnecessary.

Run the regression suite from the project root:

```sh
python -B -m unittest discover -s tests -v
```

The suite covers sign-in and logout, role and owner authorization, storage permissions, legacy schema upgrades, range downloads, collision handling, nested file operations, configured roots, and persistence across restarts. It uses temporary data.

All 26 tests passed on Windows with Python 3.14. The suite includes directory browsing, role and session management, group share permissions, missing-drive reporting, and a 128 MiB Waitress transfer with a matching SHA-256 checksum after download. Linux execution, hostname discovery from a separate device, and live browser behavior remain unverified.
