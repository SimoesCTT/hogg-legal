; Hogg Legal Windows installer (Inno Setup)
; Copyright (c) 2027 Matthew Hogg. All rights reserved.
[Setup]
AppName=Hogg Legal
AppVersion=1.0.2
AppPublisher=Matthew Hogg
AppCopyright=Copyright (c) 2027 Matthew Hogg. All rights reserved.
DefaultDirName={autopf}\Hogg Legal
DefaultGroupName=Hogg Legal
OutputDir=..\..\dist
OutputBaseFilename=HoggLegal-1.0.2-setup
Compression=lzma
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
LicenseFile=..\..\LICENSE

[Files]
Source: "..\..\dist\windows\hogg-legal.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\windows\HoggLegal.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Hogg Legal"; Filename: "{app}\HoggLegal.bat"
Name: "{autodesktop}\Hogg Legal"; Filename: "{app}\HoggLegal.bat"

[Run]
Filename: "{app}\HoggLegal.bat"; Description: "Launch Hogg Legal"; Flags: postinstall nowait
