# Windows: RustDesk-managed Foundation Sunshine

The Windows installer and portable ZIP are ordinary Foundation Sunshine packages. The native installer is not required for RustDesk-managed streaming.

1. Install the matching Windows x64 RustDesk build. As an administrator, extract the **contents** of the portable ZIP's `Sunshine` directory into the RustDesk installation directory (normally `C:\Program Files\RustDesk`). `sunshine.exe` must be beside `rustdesk.exe`; keep the bundled files in their relative locations.
2. Create an empty `config\sunshine.conf` if it does not exist. From an elevated PowerShell in the RustDesk installation directory:

   ```powershell
   New-Item -ItemType Directory -Path .\config -Force | Out-Null
   if (-not (Test-Path -LiteralPath .\config\sunshine.conf)) {
       New-Item -ItemType File -Path .\config\sunshine.conf | Out-Null
   }
   ```

   Do not overwrite an existing config, point the directory or file at a symlink/junction, or grant ordinary users write access to the installation tree. An empty config uses the managed stream's default bitrate.
3. Leave `sunshine.exe` stopped. RustDesk launches it on demand; do not start a separate Sunshine service for the managed copy.
