param(
    [string]$Root,
    # Mandatory on purpose: a defaulted name silently overwrites an unrelated
    # older artifact. Every release must state its own output name.
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9._-]+\.apk$')]
    [string]$OutName,
    # Produces <OutName>.unsigned.apk only. Never a distributable artifact.
    [switch]$Unsigned
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $MyInvocation.MyCommand.Path }
# Toolchain locations come from the environment so a clone builds on another machine.
# ANDROID_HOME is the usual SDK variable; use the same layout under either spelling.
$jdk = if ($env:JAVA_HOME) { $env:JAVA_HOME } else { throw 'Set JAVA_HOME to a JDK 17+ directory' }
$sdk = if ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT }
       elseif ($env:ANDROID_HOME) { $env:ANDROID_HOME }
       else { throw 'Set ANDROID_HOME (or ANDROID_SDK_ROOT) to the Android SDK directory' }
$bt = if ($env:ANDROID_BUILD_TOOLS) { $env:ANDROID_BUILD_TOOLS } else { Join-Path $sdk 'build-tools\36.0.0' }
$aj = if ($env:ANDROID_PLATFORM_JAR) { $env:ANDROID_PLATFORM_JAR } else { Join-Path $sdk 'platforms\android-36\android.jar' }
$env:JAVA_HOME = $jdk
$env:PATH = "$jdk\bin;$env:PATH"
foreach ($tool in @("$bt\aapt2.exe", "$bt\d8.bat", "$bt\zipalign.exe", "$bt\apksigner.bat", $aj)) {
    if (!(Test-Path -LiteralPath $tool -PathType Leaf)) {
        throw "Missing build tool: $tool (see README build section)"
    }
}
$api = Join-Path $Root 'libs\libxposed-api-102.0.0.jar'
$keystore = if ($env:PROXYTETHER_KEYSTORE) { $env:PROXYTETHER_KEYSTORE } else { Join-Path $Root 'proxytether.keystore' }
if (!(Test-Path -LiteralPath $api -PathType Leaf)) { throw 'Missing official libxposed API classes.jar' }
# An exported variable wins; otherwise read the checked-in local test credentials so a
# rebuild stays reproducible. Losing the old password forced an uninstall/reinstall.
if (!$Unsigned -and !$env:PROXYTETHER_KEYSTORE_PASSWORD) {
    $signing = Join-Path $Root 'signing.properties'
    if (Test-Path -LiteralPath $signing -PathType Leaf) {
        # Read as UTF-8 explicitly: Windows PowerShell 5.1 defaults to the ANSI codepage,
        # which mangles the CJK comments and can swallow the following newline.
        $text = [IO.File]::ReadAllText($signing, [Text.Encoding]::UTF8)
        foreach ($line in ($text -split "\r?\n")) {
            if ($line -match '^\s*PROXYTETHER_KEYSTORE_PASSWORD\s*=\s*(.+?)\s*$') {
                $env:PROXYTETHER_KEYSTORE_PASSWORD = $Matches[1]
                break
            }
        }
    }
}
if (!$Unsigned -and !$env:PROXYTETHER_KEYSTORE_PASSWORD) { throw 'Set PROXYTETHER_KEYSTORE_PASSWORD, or create signing.properties (or pass -Unsigned)' }
$build = Join-Path $Root 'build'
$work = Join-Path $build ('work-' + [Guid]::NewGuid().ToString('N'))
$classes = Join-Path $work 'classes'
$dex = Join-Path $work 'dex'
New-Item -ItemType Directory -Force $classes,$dex | Out-Null

function Invoke-BuildTool([string]$Tool, [string[]]$ToolArgs) {
    & $Tool @ToolArgs
    if ($LASTEXITCODE -ne 0) { throw "$Tool failed ($LASTEXITCODE)" }
}
$src = Join-Path $Root 'app\src\main'
$archive = Join-Path $src 'java\com\proxyTether\_archive'
$sources = @(Get-ChildItem -LiteralPath (Join-Path $src 'java') -Recurse -Filter '*.java' -File |
        Where-Object { !$_.FullName.StartsWith($archive, [StringComparison]::OrdinalIgnoreCase) } |
        Select-Object -ExpandProperty FullName)
# _archive holds superseded forwarding implementations. It must never be compiled
# into a shipped APK, but javac recurses without an exclusion, so verify both ends.
$archived = @(Get-ChildItem -LiteralPath $archive -Recurse -Filter '*.java' -File -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty BaseName)
if ($sources.Count -eq 0) { throw 'No app sources found' }
$res = Join-Path $src 'res'
$manifest = Join-Path $src 'AndroidManifest.xml'
# aapt2 must run before javac: code now references R (tile icon and label), and javac in this
# project has no generated R class otherwise. --java emits it into the work tree.
$gen = Join-Path $work 'gen'
New-Item -ItemType Directory -Force $gen | Out-Null
Invoke-BuildTool "$bt\aapt2.exe" @('compile','--dir',$res,'-o',"$work\res.zip")
Invoke-BuildTool "$bt\aapt2.exe" @('link','-o',"$work\res.apk",'-I',$aj,'--manifest',$manifest,'--java',$gen,"$work\res.zip")
$sources = $sources + @(Get-ChildItem -LiteralPath $gen -Recurse -Filter 'R.java' -File |
        Select-Object -ExpandProperty FullName)

Invoke-BuildTool "$env:JAVA_HOME\bin\javac.exe" (@('-encoding','UTF-8','--release','8','-cp',"$aj;$api",'-d',$classes) + $sources)
$classJar = Join-Path $work 'classes.jar'
Invoke-BuildTool "$env:JAVA_HOME\bin\jar.exe" @('--create','--file',$classJar,'-C',$classes,'.')
Invoke-BuildTool "$bt\d8.bat" @('--release','--min-api','29','--lib',$aj,'--classpath',$api,'--output',$dex,$classJar)

# Guard the archive exclusion: a stale class file or a re-added source must fail here
# rather than ship a superseded forwarding engine inside the APK.
$dexText = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes("$dex\classes.dex"))
foreach ($name in $archived) {
    if ($dexText.Contains($name)) { throw "Archived class leaked into classes.dex: $name" }
}
if ($dexText.Contains('com/proxyTether/diagnostic/')) { throw 'Archived diagnostic package leaked into classes.dex' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.IO.Compression
$apk = [IO.Compression.ZipFile]::Open("$work\res.apk", [IO.Compression.ZipArchiveMode]::Update)
try {
    [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($apk, "$dex\classes.dex", 'classes.dex') | Out-Null
    foreach ($name in 'module.prop','scope.list','java_init.list') {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($apk, "$src\meta-inf\xposed\$name", "META-INF/xposed/$name") | Out-Null
    }
} finally { $apk.Dispose() }
Invoke-BuildTool "$bt\zipalign.exe" @('-f','4',"$work\res.apk","$work\aligned.apk")
$final = Join-Path $build $OutName
if ($Unsigned) {
    $staged = "$final.unsigned.apk"
    Copy-Item -LiteralPath "$work\aligned.apk" -Destination $staged -Force
    Write-Host "BUILD OK (UNSIGNED, NOT DISTRIBUTABLE): $staged"
    return
}
Invoke-BuildTool "$bt\apksigner.bat" @('sign','--ks',$keystore,'--ks-key-alias','proxytether','--ks-pass','env:PROXYTETHER_KEYSTORE_PASSWORD','--v4-signing-enabled','false','--out',$final,"$work\aligned.apk")
Invoke-BuildTool "$bt\apksigner.bat" @('verify',$final)
Write-Host "BUILD OK: $final"
