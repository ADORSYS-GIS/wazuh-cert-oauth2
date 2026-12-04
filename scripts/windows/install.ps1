# Set strict mode for error handling
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Default log level and application details
$APP_NAME = if ($null -ne $env:APP_NAME) { $env:APP_NAME } else { "wazuh-cert-oauth2-client" }
$DEFAULT_WOPS_VERSION = "0.5.1"
$WOPS_VERSION = if ($null -ne $env:WOPS_VERSION) { $env:WOPS_VERSION } else { $DEFAULT_WOPS_VERSION }
$OSSEC_CONF_PATH = if ($null -ne $env:OSSEC_CONF_PATH) { $env:OSSEC_CONF_PATH } else { "C:\Program Files (x86)\ossec-agent\ossec.conf" }

# Variables
if (-not $env:WAZUH_CERT_OAUTH2_REPO_REF) {
    $env:WAZUH_CERT_OAUTH2_REPO_REF = "refs/tags/v$WOPS_VERSION"
}
$WAZUH_CERT_OAUTH2_REPO_REF = $env:WAZUH_CERT_OAUTH2_REPO_REF
$WAZUH_CERT_OAUTH2_REPO_URL = "https://raw.githubusercontent.com/ADORSYS-GIS/wazuh-cert-oauth2/$WAZUH_CERT_OAUTH2_REPO_REF"
$WAZUH_CERT_OAUTH2_RELEASE_URL = "https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/releases/download/v$WOPS_VERSION"

# Download the shared utils and verify their checksum before sourcing them.
$UtilsTmp = Join-Path $env:TEMP "wazuh-cert-oauth2-utils-$(Get-Random)"
New-Item -ItemType Directory -Path $UtilsTmp -Force | Out-Null
$script:ChecksumsPath = Join-Path $UtilsTmp "checksums.sha256"
$UtilsPath = Join-Path $UtilsTmp "utils.ps1"
Invoke-WebRequest -Uri "$WAZUH_CERT_OAUTH2_REPO_URL/checksums.sha256" -OutFile $script:ChecksumsPath -ErrorAction Stop
Invoke-WebRequest -Uri "$WAZUH_CERT_OAUTH2_REPO_URL/scripts/shared/utils.ps1" -OutFile $UtilsPath -ErrorAction Stop
$expectedHash = (Select-String -Path $script:ChecksumsPath -Pattern "scripts/shared/utils.ps1").Line.Split(" ")[0]
if ([string]::IsNullOrWhiteSpace($expectedHash) -or ((Get-FileHash -Path $UtilsPath -Algorithm SHA256).Hash.ToLower() -ne $expectedHash.ToLower())) { Write-Error "Checksum verification failed for utils.ps1"; exit 1 }
. $UtilsPath

function ConfigureEnrollment {
    $certPath = "etc\sslagent.cert"  # Updated path to etc folder
    $keyPath = "etc\sslagent.key"    # Updated path to etc folder
    $agentName = "AGENT_NAME"

    if (-not (Select-String -Path $OSSEC_CONF_PATH -Pattern "<enrollment>" -Quiet)) {

        # Read the OSSEC configuration file
        $configContent = Get-Content -Path $OSSEC_CONF_PATH -Raw

        $enrollmentBlock = @"
<enrollment>
    <agent_name>$agentName</agent_name>
    <agent_certificate_path>$certPath</agent_certificate_path>
    <agent_key_path>$keyPath</agent_key_path>
</enrollment>
"@

        # Define the pattern to locate the server block
        $serverPattern = "<server>[\s\S]*?</server>"

        # Find the end of the server block and insert the enrollment block afterward
        if ($configContent -match $serverPattern) {
            $updatedConfig = $configContent -replace "($serverPattern)", "`$1`n$enrollmentBlock"
            Set-Content -Path $OSSEC_CONF_PATH -Value $updatedConfig
            InfoMessage "Enrollment block with certificates configured successfully after the server block."
        } else {
            InfoMessage "Server block not found. Enrollment block not added."
        }
    } else {
        # Load the existing config
        [xml]$config = Get-Content $OSSEC_CONF_PATH

        # Check and add/update elements
        $enrollmentNode = $config.ossec_config.client.enrollment

        # Ensure <agent_name> exists. The Wazuh MSI creates the enrollment
        # block (with <groups>) without it, and the client needs the element
        # to write the OAuth2-derived agent name; otherwise the agent enrols
        # with its hostname.
        $agentNameNode = $enrollmentNode.SelectSingleNode("agent_name")
        if (-not $agentNameNode) {
            $agentNameNode = $config.CreateElement("agent_name")
            $agentNameNode.InnerText = ""
            [void]$enrollmentNode.AppendChild($agentNameNode)
            InfoMessage "Added missing agent_name element"
        } elseif ($agentNameNode.IsEmpty) {
            $agentNameNode.IsEmpty = $false
            InfoMessage "Expanded self-closing agent_name element"
        }

        # Update or add certificate path
        $certPathNode = $enrollmentNode.SelectSingleNode("agent_certificate_path")
        if ($certPathNode) {
            $certPathNode.InnerText = $certPath
            InfoMessage "Updated agent_certificate_path"
        } else {
            $certPathNode = $config.CreateElement("agent_certificate_path")
            $certPathNode.InnerText = $certPath
            $enrollmentNode.AppendChild($certPathNode)
            InfoMessage "Added missing agent_certificate_path element"
        }

        # Update or add key path
        $keyPathNode = $enrollmentNode.SelectSingleNode("agent_key_path")
        if ($keyPathNode) {
            $keyPathNode.InnerText = $keyPath
            InfoMessage "Updated agent_key_path"
        } else {
            $keyPathNode = $config.CreateElement("agent_key_path")
            $keyPathNode.InnerText = $keyPath
            $enrollmentNode.AppendChild($keyPathNode)
            InfoMessage "Added missing agent_key_path element"
        }

        # Save changes
        $writerSettings = New-Object System.Xml.XmlWriterSettings
        $writerSettings.Indent = $true
        $writerSettings.OmitXmlDeclaration = $true
        $writerSettings.NewLineChars = "`n"
        $writerSettings.NewLineHandling = "Replace"

        $writer = [System.Xml.XmlWriter]::Create($OSSEC_CONF_PATH, $writerSettings)
        $config.Save($writer)
        $writer.Close()

        InfoMessage "Updated enrollment block configurations."
    }
}

function Test-ConfigPattern {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Pattern,
        [Parameter(Mandatory = $true)][string]$PassMessage,
        [Parameter(Mandatory = $true)][string]$FailMessage,
        [switch]$ExpectAbsent
    )

    $found = [bool](Select-String -Path $Path -Pattern $Pattern -SimpleMatch -Quiet)
    $passed = if ($ExpectAbsent.IsPresent) { -not $found } else { $found }

    if ($passed) {
        InfoMessage $PassMessage
    } else {
        WarnMessage $FailMessage
    }
}

function Test-BinaryInstallation {
    if (Test-Path "$BIN_DIR\$APP_NAME.exe") {
        InfoMessage "Binary exists at $BIN_DIR\$APP_NAME.exe."
    } else {
        WarnMessage "Binary is missing at $BIN_DIR\$APP_NAME.exe."
    }
}

function Test-ConfigurationFile {
    # Verify the configuration file contains the required updates
    if (-not (Test-Path $OSSEC_CONF_PATH)) {
        WarnMessage "Configuration file not found at $OSSEC_CONF_PATH."
        return
    }

    Test-ConfigPattern -Path $OSSEC_CONF_PATH -Pattern "<enrollment>" `
        -PassMessage "Enrollment block is present in the configuration file." `
        -FailMessage "Enrollment block is missing in the configuration file."

    Test-ConfigPattern -Path $OSSEC_CONF_PATH `
        -Pattern "<agent_certificate_path>etc\sslagent.cert</agent_certificate_path>" `
        -PassMessage "Agent certificate path is configured correctly." `
        -FailMessage "Agent certificate path is missing in the configuration file."

    Test-ConfigPattern -Path $OSSEC_CONF_PATH `
        -Pattern "<agent_key_path>etc\sslagent.key</agent_key_path>" `
        -PassMessage "Agent key path is configured correctly." `
        -FailMessage "Agent key path is missing in the configuration file."

    Test-ConfigPattern -Path $OSSEC_CONF_PATH `
        -Pattern "<authorization_pass_path>etc\authd.pass</authorization_pass_path>" `
        -PassMessage "Authorization pass path has been correctly removed." `
        -FailMessage "Authorization pass path is still present in the configuration file." `
        -ExpectAbsent
}

function ValidateInstallation {
    Test-BinaryInstallation
    Test-ConfigurationFile

    SuccessMessage "Validation of installation and configuration completed successfully."
}

# Determine architecture and operating system
if (-not $env:OS -eq "Windows_NT") {
    ErrorExit "Unsupported operating system. This script is intended for Windows only."
}

$ARCH = if ([Environment]::Is64BitOperatingSystem) { "x86_64" } else { "x86" }

if ($ARCH -ne "x86_64" -and $ARCH -ne "x86") {
    ErrorExit "Unsupported architecture: $ARCH"
}

# Construct binary name and URL for download
$BIN_NAME = "$APP_NAME-$ARCH-pc-windows-msvc.exe"
$URL = "$WAZUH_CERT_OAUTH2_RELEASE_URL/$BIN_NAME"
$BIN_CHECKSUM_URL = "$WAZUH_CERT_OAUTH2_RELEASE_URL/checksums.sha256"

# Fallback URL if the constructed URL fails
$FALLBACK_RELEASE_URL = "https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/releases/download/v$DEFAULT_WOPS_VERSION"
$FALLBACK_URL = "$FALLBACK_RELEASE_URL/wazuh-cert-oauth2-client-x86_64-pc-windows-msvc.exe"

# Step 1: Download the binary file with checksum verification
$TEMP_FILE = New-TemporaryFile
PrintStep 1 "Downloading $BIN_NAME from $URL..."
try {
    Get-VerifiedFile -Url $URL -Destination $TEMP_FILE -ChecksumPattern $BIN_NAME -FileName $BIN_NAME -ChecksumUrl "$BIN_CHECKSUM_URL"
} catch {
    WarnMessage "Failed to download from $URL. Trying fallback URL..."
    $fallbackBinName = "wazuh-cert-oauth2-client-x86_64-pc-windows-msvc.exe"
    Get-VerifiedFile -Url $FALLBACK_URL -Destination $TEMP_FILE -ChecksumPattern $fallbackBinName -FileName $fallbackBinName -ChecksumUrl "$BIN_CHECKSUM_URL"
}

# Step 2: Install the binary based on architecture
$BIN_DIR = Get-BinDirectory

PrintStep 2 "Installing binary to $BIN_DIR..."
New-Item -ItemType Directory -Path $BIN_DIR -Force

# Check if the file already exists and remove it if so
if (Test-Path $BIN_DIR\$APP_NAME.exe) {
    WarnMessage "File $BIN_DIR\$APP_NAME.exe already exists. Replacing it..."
    Remove-Item -Path $BIN_DIR\$APP_NAME.exe -Force
}

Move-Item -Path $TEMP_FILE -Destination "$BIN_DIR\$APP_NAME.exe"
icacls "$BIN_DIR\$APP_NAME.exe" /grant "*S-1-5-32-545:(RX)"

# Step 3: Configure agent certificates
PrintStep 4 "Configuring Wazuh agent certificates..."
if (Test-Path $OSSEC_CONF_PATH) {
    ConfigureEnrollment
} else {
    WarnMessage "Wazuh agent configuration file not found at $OSSEC_CONF_PATH. Skipping agent certificate configuration."
}

# Step 4: Validate installation and configuration
PrintStep 5 "Validating installation and configuration..."
ValidateInstallation

SuccessMessage "Installation and configuration complete! You can now use '$BIN_DIR\$APP_NAME.exe' from your terminal."
InfoMessage "Run ``& '$BIN_DIR\$APP_NAME.exe' o-auth2`` to start configuring."
