; Instalador Windows da versão de desenvolvimento, compilado depois do PyInstaller.
; Mantém este AppId nas próximas versões para reconhecer a instalação existente.
#define AppVersion "1.0-preview"

[Setup]
AppId={{E95A8AE8-296F-4339-97DD-61FC83D0F086}
AppName=Diascope
AppVersion={#AppVersion}
AppVerName=Diascope {#AppVersion}
VersionInfoVersion=1.0.0.0
DefaultDirName={localappdata}\Programs\Diascope
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0
UninstallDisplayIcon={app}\Diascope.exe
OutputDir=..\dist\installer
OutputBaseFilename=Diascope-Setup-{#AppVersion}-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Files]
; Inclui a pasta _internal: o executável depende dos ficheiros que ela contém.
Source: "..\dist\Diascope\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
; O atalho no menu Iniciar permite encontrar a aplicação na pesquisa do Windows.
Name: "{userprograms}\Diascope"; Filename: "{app}\Diascope.exe"; WorkingDir: "{app}"
Name: "{userdesktop}\Diascope"; Filename: "{app}\Diascope.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\Diascope.exe"; Description: "Launch Diascope"; Flags: nowait postinstall skipifsilent
