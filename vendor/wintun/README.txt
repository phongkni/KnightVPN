KnightVPN Phase 7 uses the official Wintun 0.14.1 signed distribution.

Official page:
  https://www.wintun.net/
Official archive:
  https://www.wintun.net/builds/wintun-0.14.1.zip
Expected SHA-256:
  07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51

Run Prepare-Wintun.cmd in the project root. It downloads the official archive,
verifies SHA-256, and copies the prebuilt signed DLLs into this folder.

The x64 KnightVPN build uses bin\amd64\wintun.dll.
The x86 and ARM64-Emulated KnightVPN builds use bin\x86\wintun.dll.
The official x86 Wintun DLL contains the WoW64/native bridge used to install
and manage the native kernel driver on 64-bit systems, including ARM64.

The official Wintun archive contains its redistribution license. Prepare-Wintun.ps1
also copies that license to vendor\wintun\LICENSE.txt when present.
