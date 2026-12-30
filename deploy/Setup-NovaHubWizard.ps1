<#
.SYNOPSIS
  Nova Hub setup wizard (WPF, light theme). Started by Setup-NovaHub.ps1 / NovaHub-Setup.exe without -Silent.

.DESCRIPTION
  Collects the settings, then runs Setup-NovaHub.ps1 -Silent in a child PowerShell with those settings and shows its
  log live. The admin password is handed to "python -m hhd --set-admin-password" on stdin after the install; it is
  never put on a command line, written to disk or logged. Exit code: 0 installed, 1 failed or cancelled, 90 the window
  could not open (Setup then continues in the console).

  -Uninstall shows the uninstall pages instead and runs Setup-NovaHub.ps1 -Uninstall -Silent the same way.

  -Snapshot <folder> renders pages to PNG without installing anything (no elevation needed; used for screenshots).
#>
[CmdletBinding()]
param(
  [string]$PackageDir = "",
  [string]$LogDir = "",
  [switch]$Uninstall,
  [string]$InstallDir = "",
  [switch]$RemoveData,
  [string]$Snapshot = "",
  [string]$SnapshotPages = "0,3"              # comma list; a string so it also works with powershell -File
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "NovaHub.Setup.ps1")
try { Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms }
catch { Write-Warning "WPF is not available: $($_.Exception.Message)"; exit 90 }
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne "STA") { Write-Warning "The setup window needs an STA thread."; exit 90 }

$ServiceName = "NovaHub"
if (-not $PackageDir) { $PackageDir = Split-Path -Parent $PSScriptRoot }
$LogDirGiven = [bool]$LogDir
if (-not $LogDir) { $LogDir = Join-Path $env:ProgramData "NovaHub" }
$man = $null
try { $man = Get-Content -LiteralPath (Join-Path $PackageDir "manifest.json") -Raw | ConvertFrom-Json } catch { }
$Version = if ($man -and $man.PSObject.Properties["version"] -and $man.version) { "$($man.version)" } else { "1.0.4" }
$Commit = if ($man -and $man.PSObject.Properties["commit"] -and $man.commit) { "$($man.commit)" } else { "" }
$State = Get-HubInstallState -ServiceName $ServiceName -InstallDir $(if ($InstallDir) { $InstallDir.TrimEnd('\') } else { Join-Path $env:ProgramFiles "Nova Hub" })
if ($Uninstall) {
  # A window or script that stays in the program folder would keep it from being deleted.
  Set-Location -LiteralPath $env:SystemRoot; [Environment]::CurrentDirectory = $env:SystemRoot
  $Version = ""; $Commit = ""
  try { $ij = Get-Content -LiteralPath (Join-Path $State.InstallDir "install.json") -Raw | ConvertFrom-Json; $Version = "$($ij.Version)"; $Commit = "$($ij.Commit)" } catch { }
  if (-not $LogDirGiven) { $x = Get-HubUninstallLogDir $State.DataDir; if ($x) { $LogDir = $x } }
}
elseif (Test-HubKeepInstall $State) { $State.Kind = "Installed" }   # Setup-NovaHub.ps1 upgrades it in place (new release; data, users kept)
$Upgrade = -not $Uninstall -and $State.Kind -eq "Installed"

function Get-DefaultDataDir {
  if ($State.DataDir) { return $State.DataDir }
  foreach ($d in [IO.DriveInfo]::GetDrives()) {
    if ($d.DriveType -eq [IO.DriveType]::Fixed -and $d.IsReady -and $d.Name -ne [IO.Path]::GetPathRoot($env:SystemRoot)) { return (Join-Path $d.Name "NovaHub") }
  }
  return (Join-Path $env:ProgramData "NovaHub")
}
function Test-OtherFixedDrive { @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [IO.DriveType]::Fixed -and $_.IsReady -and $_.Name -ne [IO.Path]::GetPathRoot($env:SystemRoot) }).Count -gt 0 }

[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Nova Hub Setup" Width="820" Height="560" ResizeMode="CanMinimize" WindowStartupLocation="CenterScreen"
        Background="#FAF8F5" FontFamily="Segoe UI Variable Text, Segoe UI" FontSize="13" Foreground="#18202C" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
    <SolidColorBrush x:Key="Navy" Color="#162032"/>
    <SolidColorBrush x:Key="Blue" Color="#2B5B84"/>
    <SolidColorBrush x:Key="Gold" Color="#E0B861"/>
    <SolidColorBrush x:Key="Badge" Color="#24334D"/>
    <SolidColorBrush x:Key="Rule" Color="#DFD9CE"/>
    <SolidColorBrush x:Key="Muted" Color="#5C6675"/>
    <Style TargetType="TextBlock"><Setter Property="VerticalAlignment" Value="Center"/></Style>
    <Style x:Key="Label" TargetType="TextBlock"><Setter Property="FontSize" Value="12"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="{StaticResource Muted}"/><Setter Property="Margin" Value="0,0,0,6"/></Style>
    <Style x:Key="Title" TargetType="TextBlock"><Setter Property="FontFamily" Value="Segoe UI Variable Display, Segoe UI"/><Setter Property="FontSize" Value="20"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="{StaticResource Navy}"/><Setter Property="Margin" Value="0,0,0,20"/></Style>
    <Style x:Key="Err" TargetType="TextBlock"><Setter Property="Foreground" Value="#B91C1C"/><Setter Property="FontSize" Value="12"/><Setter Property="Margin" Value="0,10,0,0"/><Setter Property="TextWrapping" Value="Wrap"/></Style>
    <Style x:Key="Key" TargetType="TextBlock"><Setter Property="Foreground" Value="{StaticResource Muted}"/><Setter Property="Width" Value="120"/><Setter Property="Margin" Value="0,3"/></Style>
    <Style x:Key="Val" TargetType="TextBlock"><Setter Property="Margin" Value="0,3"/><Setter Property="TextTrimming" Value="CharacterEllipsis"/></Style>
    <Style TargetType="TextBox">
      <Setter Property="Height" Value="32"/><Setter Property="Padding" Value="8,0"/><Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="BorderBrush" Value="#DFD9CE"/><Setter Property="BorderThickness" Value="1"/><Setter Property="Background" Value="#F5F2EC"/>
    </Style>
    <Style TargetType="PasswordBox">
      <Setter Property="Height" Value="32"/><Setter Property="Padding" Value="8,0"/><Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="BorderBrush" Value="#DFD9CE"/><Setter Property="BorderThickness" Value="1"/><Setter Property="Background" Value="#F5F2EC"/>
    </Style>
    <Style TargetType="ComboBox"><Setter Property="Height" Value="32"/><Setter Property="VerticalContentAlignment" Value="Center"/><Setter Property="Padding" Value="8,0"/></Style>
    <Style TargetType="RadioButton"><Setter Property="Margin" Value="0,0,0,10"/><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
    <Style TargetType="CheckBox"><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="Height" Value="32"/><Setter Property="MinWidth" Value="92"/><Setter Property="Padding" Value="16,0"/><Setter Property="Margin" Value="8,0,0,0"/>
      <Setter Property="Background" Value="#F5F2EC"/><Setter Property="Foreground" Value="{StaticResource Navy}"/><Setter Property="BorderBrush" Value="#DFD9CE"/>
      <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="6" Padding="{TemplateBinding Padding}">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.88"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value></Setter>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="{StaticResource Blue}"/><Setter Property="Foreground" Value="White"/><Setter Property="BorderBrush" Value="{StaticResource Blue}"/>
    </Style>
  </Window.Resources>
  <DockPanel>
    <Border DockPanel.Dock="Top" Background="{StaticResource Navy}" Height="56">
      <DockPanel Margin="24,0">
        <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
          <Border Width="28" Height="28" CornerRadius="7" Background="{StaticResource Badge}" Margin="0,0,10,0">
            <Viewbox Width="18" Height="18" Stretch="Uniform" HorizontalAlignment="Center" VerticalAlignment="Center">
              <Canvas Width="32" Height="32">
                <Path Fill="{StaticResource Gold}" Data="M16,4.5 L18.6,13.4 L27.5,16 L18.6,18.6 L16,27.5 L13.4,18.6 L4.5,16 L13.4,13.4 Z"/>
                <Ellipse Width="5.2" Height="5.2" Canvas.Left="13.4" Canvas.Top="13.4" Fill="{StaticResource Badge}"/>
              </Canvas>
            </Viewbox>
          </Border>
          <TextBlock Text="Nova Hub" Foreground="#F5F3EF" FontFamily="Segoe UI Variable Display, Segoe UI" FontSize="15" FontWeight="SemiBold"/>
        </StackPanel>
        <TextBlock x:Name="HdrVer" DockPanel.Dock="Right" HorizontalAlignment="Right" Foreground="#9AA4B4" FontSize="12"/>
      </DockPanel>
    </Border>
    <Grid DockPanel.Dock="Top" Height="4">
      <Grid.ColumnDefinitions><ColumnDefinition Width="72*"/><ColumnDefinition Width="28*"/></Grid.ColumnDefinitions>
      <Border Background="{StaticResource Navy}"/><Border Grid.Column="1" Background="{StaticResource Gold}"/>
    </Grid>
    <Border DockPanel.Dock="Bottom" Background="#F5F2EC" BorderBrush="{StaticResource Rule}" BorderThickness="0,1,0,0" Height="60">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" VerticalAlignment="Center" Margin="0,0,24,0">
        <Button x:Name="BtnCancel" Content="Cancel" Style="{StaticResource Btn}"/>
        <Button x:Name="BtnBack" Content="Back" Style="{StaticResource Btn}"/>
        <Button x:Name="BtnNext" Content="Next" Style="{StaticResource Primary}"/>
      </StackPanel>
    </Border>
    <Border DockPanel.Dock="Left" Width="196" Background="#F0ECE4" BorderBrush="{StaticResource Rule}" BorderThickness="0,0,1,0">
      <StackPanel x:Name="Steps" Margin="0,20,0,0"/>
    </Border>
    <Border Background="White" Padding="32,26,32,16">
      <Grid>
        <!-- 0 Welcome -->
        <StackPanel x:Name="P0">
          <TextBlock x:Name="WTitle" Style="{StaticResource Title}" FontSize="26" Margin="0,0,0,4"/>
          <TextBlock x:Name="WSub" Foreground="{StaticResource Muted}" Margin="0,0,0,22"/>
          <Border x:Name="WPrev" BorderBrush="{StaticResource Rule}" BorderThickness="1" CornerRadius="8" Padding="16,12" Background="#F7F6F5">
            <StackPanel>
              <StackPanel Orientation="Horizontal" Margin="0,0,0,8">
                <Border Width="4" Height="16" Background="{StaticResource Gold}" CornerRadius="2" Margin="0,0,8,0"/>
                <TextBlock x:Name="WPrevTitle" FontWeight="SemiBold" Foreground="{StaticResource Navy}"/>
              </StackPanel>
              <StackPanel x:Name="WRows"/>
              <CheckBox x:Name="WRepair" Margin="0,10,0,0" IsChecked="True" Content="Remove and reinstall &#xB7; keep data folder and certificate"/>
            </StackPanel>
          </Border>
          <CheckBox x:Name="WWipe" Margin="0,18,0,0" Visibility="Collapsed" Content="Delete data folder, database, logs and backups"/>
          <TextBlock x:Name="WWipeWarn" Style="{StaticResource Err}" Margin="24,6,0,0" Visibility="Collapsed" Text="Permanent"/>
        </StackPanel>
        <!-- 1 Install folder -->
        <StackPanel x:Name="P1" Visibility="Collapsed">
          <TextBlock Text="Install folder" Style="{StaticResource Title}"/>
          <TextBlock Text="Folder" Style="{StaticResource Label}"/>
          <DockPanel><Button x:Name="BtnInstBrowse" DockPanel.Dock="Right" Content="Browse" Style="{StaticResource Btn}"/><TextBox x:Name="TInst"/></DockPanel>
          <TextBlock x:Name="EInst" Style="{StaticResource Err}"/>
        </StackPanel>
        <!-- 2 Data folder -->
        <StackPanel x:Name="P2" Visibility="Collapsed">
          <TextBlock Text="Data and database" Style="{StaticResource Title}"/>
          <TextBlock Text="Data folder" Style="{StaticResource Label}"/>
          <DockPanel><Button x:Name="BtnDataBrowse" DockPanel.Dock="Right" Content="Browse" Style="{StaticResource Btn}"/><TextBox x:Name="TData"/></DockPanel>
          <TextBlock Text="Database folder" Style="{StaticResource Label}" Margin="0,16,0,6"/>
          <DockPanel><Button x:Name="BtnDbBrowse" DockPanel.Dock="Right" Content="Browse" Style="{StaticResource Btn}"/><TextBox x:Name="TDb"/></DockPanel>
          <StackPanel Margin="0,16,0,0">
            <StackPanel Orientation="Horizontal"><TextBlock Text="Database" Style="{StaticResource Key}"/><TextBlock x:Name="LDb" Style="{StaticResource Val}"/></StackPanel>
            <StackPanel Orientation="Horizontal"><TextBlock Text="Logs" Style="{StaticResource Key}"/><TextBlock x:Name="LLogs" Style="{StaticResource Val}"/></StackPanel>
            <StackPanel Orientation="Horizontal"><TextBlock Text="Free space" Style="{StaticResource Key}"/><TextBlock x:Name="LFree" Style="{StaticResource Val}"/></StackPanel>
          </StackPanel>
          <TextBlock x:Name="EData" Style="{StaticResource Err}"/>
        </StackPanel>
        <!-- 3 Port and TLS -->
        <StackPanel x:Name="P3" Visibility="Collapsed">
          <TextBlock Text="Port and certificate" Style="{StaticResource Title}"/>
          <TextBlock Text="HTTPS port" Style="{StaticResource Label}"/>
          <TextBox x:Name="TPort" Width="120" HorizontalAlignment="Left"/>
          <TextBlock Text="Certificate" Style="{StaticResource Label}" Margin="0,20,0,8"/>
          <RadioButton x:Name="RSelf" GroupName="tls" Content="Self-signed (new)" IsChecked="True"/>
          <RadioButton x:Name="RStore" GroupName="tls" Content="Local Computer &#x203A; Personal"/>
          <ComboBox x:Name="CCert" Margin="22,0,0,0" IsEnabled="False"/>
          <TextBlock x:Name="EPort" Style="{StaticResource Err}"/>
        </StackPanel>
        <!-- 4 Firewall -->
        <StackPanel x:Name="P4" Visibility="Collapsed">
          <TextBlock Text="Firewall" Style="{StaticResource Title}"/>
          <CheckBox x:Name="KFw" IsChecked="True" Content="Allow inbound HTTPS"/>
          <StackPanel Margin="26,14,0,0">
            <StackPanel Orientation="Horizontal"><TextBlock Text="Rule" Style="{StaticResource Key}"/><TextBlock Text="NovaHub-In-TCP" Style="{StaticResource Val}"/></StackPanel>
            <StackPanel Orientation="Horizontal"><TextBlock Text="Port" Style="{StaticResource Key}"/><TextBlock x:Name="LFwPort" Style="{StaticResource Val}"/></StackPanel>
            <StackPanel Orientation="Horizontal"><TextBlock Text="Profiles" Style="{StaticResource Key}"/><TextBlock Text="Domain, Private" Style="{StaticResource Val}"/></StackPanel>
          </StackPanel>
        </StackPanel>
        <!-- 5 Admin -->
        <StackPanel x:Name="P5" Visibility="Collapsed" Width="360" HorizontalAlignment="Left">
          <TextBlock Text="First admin" Style="{StaticResource Title}"/>
          <TextBlock Text="User name" Style="{StaticResource Label}"/>
          <TextBox Text="admin" IsReadOnly="True" Background="#F7F6F5" Foreground="{StaticResource Muted}"/>
          <TextBlock Text="Password" Style="{StaticResource Label}" Margin="0,16,0,6"/>
          <PasswordBox x:Name="Pw1"/>
          <TextBlock Text="Confirm password" Style="{StaticResource Label}" Margin="0,16,0,6"/>
          <PasswordBox x:Name="Pw2"/>
          <TextBlock x:Name="EPw" Style="{StaticResource Err}"/>
        </StackPanel>
        <!-- 8 High availability (shown between Firewall and First admin) -->
        <StackPanel x:Name="P8" Visibility="Collapsed" Width="520" HorizontalAlignment="Left">
          <TextBlock Text="High availability" Style="{StaticResource Title}"/>
          <StackPanel Orientation="Horizontal">
            <RadioButton x:Name="RHaOff" GroupName="ha" Content="Single server" IsChecked="True" Margin="0,0,24,0"/>
            <RadioButton x:Name="RHaPri" GroupName="ha" Content="Primary (active)" Margin="0,0,24,0"/>
            <RadioButton x:Name="RHaSec" GroupName="ha" Content="Secondary (standby)" Margin="0"/>
          </StackPanel>
          <StackPanel x:Name="HaBox" Visibility="Collapsed" Margin="0,18,0,0">
            <TextBlock Text="Node name" Style="{StaticResource Label}"/>
            <TextBox x:Name="THaNode" Width="240" HorizontalAlignment="Left" MaxLength="40"/>
            <TextBlock x:Name="LHaPeer" Text="Primary address" Style="{StaticResource Label}" Margin="0,14,0,6"/>
            <DockPanel><Button x:Name="BtnHaCert" DockPanel.Dock="Right" Content="Check" Style="{StaticResource Btn}"/><TextBox x:Name="THaPeer"/></DockPanel>
            <StackPanel Orientation="Horizontal" Margin="0,4,0,0"><TextBlock Text="SHA-256" Style="{StaticResource Key}" Width="64"/><TextBlock x:Name="LHaThumb" Style="{StaticResource Val}" FontFamily="Cascadia Mono, Consolas" FontSize="11" MaxWidth="456"/></StackPanel>
            <Grid Margin="0,10,0,0">
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="16"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <StackPanel><TextBlock Text="Pair key" Style="{StaticResource Label}"/><PasswordBox x:Name="HaKey1"/></StackPanel>
              <StackPanel Grid.Column="2"><TextBlock Text="Confirm pair key" Style="{StaticResource Label}"/><PasswordBox x:Name="HaKey2"/></StackPanel>
            </Grid>
          </StackPanel>
          <TextBlock x:Name="EHa" Style="{StaticResource Err}"/>
        </StackPanel>
        <!-- 6 Install -->
        <DockPanel x:Name="P6" Visibility="Collapsed">
          <TextBlock x:Name="ITitle" DockPanel.Dock="Top" Text="Installing" Style="{StaticResource Title}" Margin="0,0,0,14"/>
          <DockPanel DockPanel.Dock="Top" Margin="0,0,0,8">
            <TextBlock x:Name="IPct" DockPanel.Dock="Right" Foreground="{StaticResource Muted}"/>
            <TextBlock x:Name="IStep" FontWeight="SemiBold" Foreground="{StaticResource Navy}"/>
          </DockPanel>
          <ProgressBar x:Name="IBar" DockPanel.Dock="Top" Height="6" Minimum="0" Maximum="100" Foreground="{StaticResource Gold}" Background="#E9E7E4" BorderThickness="0" Margin="0,0,0,14"/>
          <TextBox x:Name="ILog" Height="Auto" IsReadOnly="True" VerticalContentAlignment="Top" Padding="10,8" FontFamily="Cascadia Mono, Consolas" FontSize="11"
                   Background="#F7F6F5" BorderBrush="{StaticResource Rule}" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" TextWrapping="NoWrap"/>
        </DockPanel>
        <!-- 7 Finish -->
        <StackPanel x:Name="P7" Visibility="Collapsed">
          <StackPanel Orientation="Horizontal" Margin="0,0,0,20">
            <Border x:Name="FMark" Width="28" Height="28" CornerRadius="14" Background="#1F7A4D" Margin="0,0,12,0">
              <TextBlock x:Name="FMarkT" Text="&#x2713;" Foreground="White" FontWeight="Bold" HorizontalAlignment="Center"/>
            </Border>
            <TextBlock x:Name="FTitle" Style="{StaticResource Title}" Margin="0"/>
          </StackPanel>
          <StackPanel x:Name="FRows"/>
          <StackPanel Orientation="Horizontal" Margin="0,22,0,0">
            <Button x:Name="BtnOpen" Content="Open Nova Hub" Style="{StaticResource Primary}" Margin="0,0,8,0"/>
            <Button x:Name="BtnLog" Content="Open log" Style="{StaticResource Btn}" Margin="0"/>
          </StackPanel>
        </StackPanel>
      </Grid>
    </Border>
  </DockPanel>
</Window>
"@

$win = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$ui = @{}
$xaml.SelectNodes("//*[@*[local-name()='Name']]") | ForEach-Object { $n = $_.GetAttribute("Name", "http://schemas.microsoft.com/winfx/2006/xaml"); if ($n) { $ui[$n] = $win.FindName($n) } }
# Hub icon on the title bar (taskbar uses the .lnk from Start-HubWizardWithIcon when launched from Setup.exe).
try {
  $ico = Resolve-HubSetupIcon -PackageDir $PackageDir -ScriptRoot $PSScriptRoot
  if ($ico) {
    $win.Icon = [Windows.Media.Imaging.BitmapFrame]::Create([Uri]::new($ico), [Windows.Media.Imaging.BitmapCreateOptions]::None, [Windows.Media.Imaging.BitmapCacheOption]::OnLoad)   # OnLoad: the file isn't kept open
    try {
      $aumid = Add-Type -MemberDefinition @"
[DllImport("shell32.dll", CharSet = CharSet.Unicode)]
public static extern int SetCurrentProcessExplicitAppUserModelID(string appID);
"@ -Name HubSetupAumid$([Guid]::NewGuid().ToString("N").Substring(0, 8)) -Namespace NovaHub -PassThru
      [void]$aumid::SetCurrentProcessExplicitAppUserModelID("Nova.NovaHub.Setup")
    } catch { }
  }
} catch { }

$StepNames = @("Welcome", "Install folder", "Data and database", "Port and certificate", "Firewall", "First admin", "Install", "Finish", "High availability")
if ($Uninstall) { $StepNames[0] = "Confirm"; $StepNames[6] = "Uninstall" }
$Script:HaThumb = ""; $Script:HaThumbUrl = ""; $Script:HaProc = $null
$Script:Page = 0
$Check = [string][char]0x2713; $Dot = [string][char]0xB7; $Ell = [string][char]0x2026
$Script:Proc = $null
$Script:LogPath = ""
$Script:LogPos = 0
$Script:Result = 1
$Script:Busy = $false

function New-Row([string]$k, [string]$v) {
  $sp = New-Object Windows.Controls.StackPanel; $sp.Orientation = "Horizontal"
  $a = New-Object Windows.Controls.TextBlock; $a.Text = $k; $a.Style = $win.FindResource("Key")
  $b = New-Object Windows.Controls.TextBlock; $b.Text = $v; $b.Style = $win.FindResource("Val"); $b.MaxWidth = 430; $b.ToolTip = $v
  [void]$sp.Children.Add($a); [void]$sp.Children.Add($b); return $sp
}
$Script:HasUsers = $false   # the chosen database already has users: their passwords stay, so First admin is not shown
function Get-Visible {
  if ($Upgrade -or $Uninstall) { return @(0, 6, 7) }
  if ($Script:HasUsers) { return @(0, 1, 2, 3, 4, 8, 6, 7) }
  return @(0, 1, 2, 3, 4, 8, 5, 6, 7)
}
function Show-Steps {
  $ui.Steps.Children.Clear()
  $vis = Get-Visible
  $at = [Array]::IndexOf($vis, $Script:Page)
  foreach ($i in $vis) {
    $active = $i -eq $Script:Page; $done = [Array]::IndexOf($vis, $i) -lt $at
    $g = New-Object Windows.Controls.DockPanel; $g.Height = 34; $g.Margin = "0,0,0,2"
    $bar = New-Object Windows.Controls.Border; $bar.Width = 3; $bar.Background = $(if ($active) { $win.FindResource("Gold") } else { [Windows.Media.Brushes]::Transparent })
    [Windows.Controls.DockPanel]::SetDock($bar, "Left"); [void]$g.Children.Add($bar)
    $t = New-Object Windows.Controls.TextBlock; $t.Margin = "21,0,8,0"
    $t.Text = $(if ($done) { "$Check  " } else { "" }) + $StepNames[$i]
    $t.FontWeight = $(if ($active) { "SemiBold" } else { "Normal" })
    $t.Foreground = $(if ($active) { $win.FindResource("Navy") } else { $win.FindResource("Muted") })
    [void]$g.Children.Add($t)
    if ($active) { $g.Background = [Windows.Media.Brushes]::White }
    [void]$ui.Steps.Children.Add($g)
  }
}
function Show-Page([int]$p) {
  $Script:Page = $p
  for ($i = 0; $i -le 8; $i++) { $ui["P$i"].Visibility = $(if ($i -eq $p) { "Visible" } else { "Collapsed" }) }
  $ui.BtnBack.Visibility = $(if ($p -eq 0 -or $p -ge 6) { "Collapsed" } else { "Visible" })
  $ui.BtnNext.Content = $(switch ($p) { 0 { if ($Uninstall) { if ($ui.WWipe.IsChecked) { "Uninstall and delete data" } else { "Uninstall" } } elseif ($Upgrade) { "Upgrade" } else { "Next" } } 5 { "Install" } 7 { "Close" } 8 { if ($Script:HasUsers) { "Install" } else { "Next" } } default { "Next" } })
  $ui.BtnNext.Visibility = $(if ($p -eq 6) { "Collapsed" } else { "Visible" })
  $ui.BtnCancel.Visibility = $(if ($p -ge 6) { "Collapsed" } else { "Visible" })
  if ($p -eq 2) { Update-DataInfo }
  if ($p -eq 4) { $ui.LFwPort.Text = "TCP $($ui.TPort.Text.Trim())"; $ui.KFw.Content = "Allow inbound HTTPS on TCP $($ui.TPort.Text.Trim())" }
  if ($p -eq 0 -and $Uninstall) { $ui.BtnNext.IsEnabled = $State.Kind -ne "None" }
  elseif ($p -eq 0) { $ui.BtnNext.IsEnabled = ($State.Kind -ne "Partial") -or [bool]$ui.WRepair.IsChecked }
  Show-Steps
}
function Update-DataInfo {
  $d = $ui.TData.Text.Trim().TrimEnd('\')
  # The database folder follows the data folder until it is changed by hand.
  if (-not $Script:DbEdited) { $Script:DbSync = $true; $ui.TDb.Text = Join-Path $d "data"; $Script:DbSync = $false }
  $b = $ui.TDb.Text.Trim().TrimEnd('\')
  $ui.LDb.Text = $(if ($b) { "$b\hub.db" } else { "" }); $ui.LLogs.Text = Join-Path $d "logs"
  $ui.LFree.Text = ""
  try { $root = [IO.Path]::GetPathRoot($b); $di = New-Object IO.DriveInfo($root); if ($di.IsReady) { $ui.LFree.Text = "{0:N0} GB on {1}" -f ($di.AvailableFreeSpace / 1GB), $root.TrimEnd('\') } } catch { }
}

# --- initial values --------------------------------------------------------------------------------------------
$ui.HdrVer.Text = "$(if ($Uninstall) { 'Uninstall' } else { 'Setup' })$(if ($Version) { "  $Dot  $Version" })$(if ($Commit) { "  $Dot  $Commit" })"
$ui.WTitle.Text = "Nova Hub $Version"
$ui.WSub.Text = $(switch ($State.Kind) { "Installed" { "Upgrade" } "Partial" { "Repair and install" } default { "Install" } })
if ($State.Kind -eq "None") { $ui.WPrev.Visibility = "Collapsed" }
else {
  $ui.WPrevTitle.Text = $(if ($State.Kind -eq "Partial") { "Incomplete install found" } else { "Installed" })
  if ($State.Service) { [void]$ui.WRows.Children.Add((New-Row "Service" "$($State.Service) $Dot $($State.ServiceState) $Dot $($State.ServiceAccount)")) }
  if ($State.StateFile -or (Test-Path -LiteralPath $State.InstallDir)) { [void]$ui.WRows.Children.Add((New-Row "Program folder" $State.InstallDir)) }
  if ($State.DataDir) { [void]$ui.WRows.Children.Add((New-Row "Data folder" $State.DataDir)) }
  if ($State.CertThumbprint) { [void]$ui.WRows.Children.Add((New-Row "Certificate" "$($State.CertSubject) $Dot $($State.CertThumbprint.Substring(0, 8))$Ell")) }
  if ($State.ArpKey) { [void]$ui.WRows.Children.Add((New-Row "Apps entry" "Nova Hub")) }
  if ($State.StartMenuLink) { [void]$ui.WRows.Children.Add((New-Row "Shortcut" (Split-Path -Leaf $State.StartMenuLink))) }
  if ($State.Kind -ne "Partial") { $ui.WRepair.Visibility = "Collapsed" }
}
if ($Uninstall) {
  $win.Title = "Nova Hub Uninstall"
  $ui.WTitle.Text = "Uninstall Nova Hub"; $ui.WSub.Text = $(if ($State.Kind -eq "None") { "Not installed" } else { $Version }); $ui.ITitle.Text = "Uninstalling"
  $ui.WPrevTitle.Text = "Installed"; $ui.WRepair.Visibility = "Collapsed"
  if ($State.Kind -ne "None" -and $State.DataDir) { $ui.WWipe.Visibility = "Visible"; $ui.WWipe.IsChecked = [bool]$RemoveData; if ($RemoveData) { $ui.WWipeWarn.Visibility = "Visible" } }
}
$ui.THaNode.Text = $env:COMPUTERNAME
$ui.TInst.Text = $State.InstallDir
$Script:DbEdited = $false; $Script:DbSync = $false
$ui.TData.Text = Get-DefaultDataDir
if ($State.DataDir) {
  $b = Split-Path -Parent (Get-HubDatabasePath $State.DataDir)
  if ($b -ine (Join-Path $State.DataDir "data")) { $ui.TDb.Text = $b; $Script:DbEdited = $true }
  if ($State.Kind -ne "None") { [void]$ui.WRows.Children.Add((New-Row "Database" (Get-HubDatabasePath $State.DataDir))) }
}
$ui.TPort.Text = $(if ($State.Port) { "$($State.Port)" } elseif ($State.ConsolePort) { "$($State.ConsolePort)" } else { "8443" })   # A console instance keeps its port
$certs = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } | Sort-Object NotAfter -Descending)
foreach ($c in $certs) {
  $name = ($c.Subject -replace '^CN=', '' -split ',')[0]
  $it = New-Object Windows.Controls.ComboBoxItem
  $it.Content = "{0}  $Dot  expires {1:yyyy-MM-dd}  $Dot  {2}$Ell" -f $name, $c.NotAfter, $c.Thumbprint.Substring(0, 8)
  $it.Tag = $c.Thumbprint
  [void]$ui.CCert.Items.Add($it)
  if ($c.Thumbprint -eq $State.CertThumbprint) { $ui.CCert.SelectedItem = $it; $ui.RStore.IsChecked = $true; $ui.CCert.IsEnabled = $true }
}
if (-not $certs.Count) { $ui.RStore.IsEnabled = $false }

# --- validation ------------------------------------------------------------------------------------------------
function Test-LocalPath([string]$p) { return ($p -and [IO.Path]::IsPathRooted($p) -and -not $p.StartsWith("\\") -and $p -match '^[A-Za-z]:\\') }
function Confirm-Page([int]$p) {
  switch ($p) {
    1 {
      $v = $ui.TInst.Text.Trim().TrimEnd('\'); $ui.EInst.Text = ""
      if (-not (Test-LocalPath $v)) { $ui.EInst.Text = "Enter a local folder, for example C:\Program Files\Nova Hub."; return $false }
      if (-not (Test-Path -LiteralPath ([IO.Path]::GetPathRoot($v)))) { $ui.EInst.Text = "Drive not found."; return $false }
      if ((Test-Path -LiteralPath $v) -and @(Get-ChildItem -LiteralPath $v -Force -ErrorAction SilentlyContinue).Count -and -not ($State.Kind -eq "Partial" -and $v -ieq $State.InstallDir.TrimEnd('\'))) {
        $ui.EInst.Text = "Folder is not empty."; return $false
      }
      $ui.TInst.Text = $v
    }
    2 {
      $v = $ui.TData.Text.Trim().TrimEnd('\'); $ui.EData.Text = ""
      if (-not (Test-LocalPath $v)) { $ui.EData.Text = "Enter a local folder, for example D:\NovaHub."; return $false }
      $root = [IO.Path]::GetPathRoot($v)
      $di = $null; try { $di = New-Object IO.DriveInfo($root) } catch { }
      if (-not $di -or -not $di.IsReady -or $di.DriveType -ne [IO.DriveType]::Fixed) { $ui.EData.Text = "Choose a folder on a local fixed drive."; return $false }
      if ($root -ieq [IO.Path]::GetPathRoot($env:SystemRoot) -and (Test-OtherFixedDrive)) { $ui.EData.Text = "Choose a drive other than $($root.TrimEnd('\'))."; return $false }
      $inst = $ui.TInst.Text.Trim().TrimEnd('\')
      if ($v -ieq $inst -or $v.StartsWith("$inst\", [StringComparison]::OrdinalIgnoreCase)) { $ui.EData.Text = "Keep the data folder outside the install folder."; return $false }
      $why = Test-HubDataDir $v
      if ($why) { $ui.EData.Text = $why; return $false }
      $b = $ui.TDb.Text.Trim().TrimEnd('\')
      if (-not $b) { $ui.EData.Text = "Enter a database folder."; return $false }
      $why = Test-HubDatabaseDir $b $inst $v
      if ($why) { $ui.EData.Text = "Database: $why"; return $false }
      $ui.TData.Text = $v; $ui.TDb.Text = $b
      $Script:HasUsers = Test-HubHasUsers $v (Join-Path $PackageDir "python\python.exe") (Join-Path $b "hub.db")
      if ($Script:HasUsers) { $ui.Pw1.Clear(); $ui.Pw2.Clear() }
    }
    3 {
      $ui.EPort.Text = ""; $n = 0
      if (-not [int]::TryParse($ui.TPort.Text.Trim(), [ref]$n) -or $n -lt 1 -or $n -gt 65535) { $ui.EPort.Text = "Port must be 1-65535."; return $false }
      $busy = Get-NetTCPConnection -LocalPort $n -State Listen -ErrorAction SilentlyContinue
      if ($busy) { $ui.EPort.Text = "Port $n is in use (PID $(@($busy)[0].OwningProcess))."; return $false }
      if ($ui.RStore.IsChecked -and -not $ui.CCert.SelectedItem) { $ui.EPort.Text = "Choose a certificate."; return $false }
    }
    8 {
      $ui.EHa.Text = ""
      if ($ui.RHaOff.IsChecked) { return $true }
      if ($ui.THaNode.Text.Trim() -notmatch '^[A-Za-z0-9._-]{1,40}$') { $ui.EHa.Text = "Node name: letters, digits, . _ - (40 max)."; return $false }
      $u = $ui.THaPeer.Text.Trim().TrimEnd('/')
      if ($u -and $u -notmatch '^https://[A-Za-z0-9.-]+(:\d{1,5})?$') { $ui.EHa.Text = "Address must look like https://server:port"; return $false }
      if ($ui.RHaSec.IsChecked -and -not $u) { $ui.EHa.Text = "Enter the primary address."; return $false }
      if ($ui.RHaSec.IsChecked -and ($Script:HaThumbUrl -ne $u -or -not $Script:HaThumb)) { $ui.EHa.Text = "Check the primary certificate first."; return $false }
      if ($ui.HaKey1.Password.Length -lt 20) { $ui.EHa.Text = "Pair key: at least 20 characters, same on both nodes."; return $false }
      if ($ui.HaKey1.Password -cne $ui.HaKey2.Password) { $ui.EHa.Text = "Pair keys do not match."; return $false }
      $ui.THaPeer.Text = $u
    }
    5 {
      $ui.EPw.Text = ""
      $a = $ui.Pw1.Password; $b = $ui.Pw2.Password
      if ($a.Length -lt 12) { $ui.EPw.Text = "At least 12 characters."; return $false }
      if ($a -match 'admin') { $ui.EPw.Text = "Must not contain the user name."; return $false }
      if ($a -cne $b) { $ui.EPw.Text = "Passwords do not match."; return $false }
    }
  }
  return $true
}

# --- install -----------------------------------------------------------------------------------------------------
$Milestones = [ordered]@{ "Uninstall" = 5; "Stop and remove the service" = 15; "Remove program files" = 55; "Remove data" = 85; "Install" = 10; "Upgrade" = 10; "Folders and files" = 15; "Preflight" = 12; "Stage the new version" = 18; "Stop and back up" = 50; "Switch to the new version" = 58; "TLS" = 62; "Service" = 70; "Permissions" = 78; "Firewall" = 82; "Start" = 88; "Rollback" = 95 }
function Add-Log([string]$t) { $ui.ILog.AppendText($t); $ui.ILog.ScrollToEnd() }
function Read-LogTail {
  if (-not $Script:LogPath -or -not (Test-Path -LiteralPath $Script:LogPath)) { return }
  try {
    $fs = New-Object IO.FileStream($Script:LogPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
      if ($fs.Length -le $Script:LogPos) { return }
      [void]$fs.Seek($Script:LogPos, [IO.SeekOrigin]::Begin)
      $buf = New-Object byte[] ($fs.Length - $Script:LogPos)
      $n = $fs.Read($buf, 0, $buf.Length); $Script:LogPos += $n
      $txt = [Text.Encoding]::UTF8.GetString($buf, 0, $n).TrimStart([char]0xFEFF)
    } finally { $fs.Dispose() }
    Add-Log $txt
    foreach ($l in ($txt -split "`n")) {
      if ($l -match '^==> (.+)$') {
        $s = $Matches[1].Trim(); $ui.IStep.Text = $s
        foreach ($k in $Milestones.Keys) { if ($s.StartsWith($k)) { $ui.IBar.Value = [Math]::Max($ui.IBar.Value, $Milestones[$k]) } }
      }
      elseif ($l -match 'pip install|Successfully installed') { $ui.IBar.Value = [Math]::Max($ui.IBar.Value, 45) }
      elseif ($l -match 'hhd check') { $ui.IBar.Value = [Math]::Max($ui.IBar.Value, 58) }
    }
    $ui.IPct.Text = "{0:N0}%" -f $ui.IBar.Value
  } catch { }
}
function Q([string]$s) { return '"' + $s.TrimEnd('\') + '"' }
function Start-Install {
  Show-Page 6
  $Script:Busy = $true
  if (-not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
  $Script:LogPath = Join-Path $LogDir ("setup-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
  $setup = Join-Path $PSScriptRoot "Setup-NovaHub.ps1"
  $argv = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Q $setup), "-Silent", "-PackageDir", (Q $PackageDir), "-LogPath", (Q $Script:LogPath))
  if ($Uninstall) {
    $argv += @("-Uninstall", "-InstallDir", (Q $State.InstallDir))
    if ($ui.WWipe.IsChecked) { $argv += "-RemoveData" }
  }
  elseif (-not $Upgrade) {
    $argv += @("-InstallDir", (Q $ui.TInst.Text), "-DataDir", (Q $ui.TData.Text), "-DatabaseDir", (Q $ui.TDb.Text), "-Port", $ui.TPort.Text.Trim())
    if ($ui.RStore.IsChecked) { $argv += @("-Tls", "Thumbprint", "-TlsThumbprint", "$($ui.CCert.SelectedItem.Tag)") } else { $argv += @("-Tls", "SelfSigned") }
    if (-not $ui.KFw.IsChecked) { $argv += "-NoFirewall" }
  }
  Add-Log "Log: $($Script:LogPath)`r`n"
  $Script:Proc = Start-Process -FilePath "powershell.exe" -ArgumentList ($argv -join " ") -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -PassThru
  $Script:Timer = New-Object Windows.Threading.DispatcherTimer
  $Script:Timer.Interval = [TimeSpan]::FromMilliseconds(400)
  $Script:Timer.Add_Tick({
    Read-LogTail
    if ($Script:Proc -and $Script:Proc.HasExited) {
      $Script:Timer.Stop(); Start-Sleep -Milliseconds 300; Read-LogTail
      $code = $Script:Proc.ExitCode
      if ($Uninstall) { Show-Uninstalled $code; return }
      $pwOk = $true
      if ($code -eq 0 -and -not $Upgrade) {
        $ui.IStep.Text = "First admin"
        # A data folder that already has users keeps them; First admin never resets a password.
        if (Test-HubHasUsers $ui.TData.Text (Join-Path $ui.TInst.Text "venv\Scripts\python.exe")) { $Script:HasUsers = $true; Add-Log "First admin skipped: the data folder already has users.`r`n" }
        else { $pwOk = Set-AdminPassword }
      }
      if ($code -eq 0 -and -not $Upgrade -and -not $ui.RHaOff.IsChecked) { Start-HaSetup $pwOk; return }
      Show-Finish ($code -eq 0) $code $pwOk
    }
  })
  $Script:Timer.Start()
}
function Get-HubPeerThumbprint([string]$url) {
  # SHA-256 of the peer's certificate (DER), shown for the admin to compare with Settings > High availability on the primary.
  # ha-setup refuses to pair when the certificate it fetches has a different thumbprint.
  $u = [Uri]$url
  $tcp = New-Object Net.Sockets.TcpClient
  try {
    $iar = $tcp.BeginConnect($u.Host, $(if ($u.Port -gt 0) { $u.Port } else { 443 }), $null, $null)
    if (-not $iar.AsyncWaitHandle.WaitOne(8000)) { throw "Can't reach $($u.Authority)." }
    $tcp.EndConnect($iar)
    $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, ([Net.Security.RemoteCertificateValidationCallback] { $true }))
    try {
      $ssl.AuthenticateAsClient($u.Host, $null, [Security.Authentication.SslProtocols]::Tls12, $false)
      $sha = [Security.Cryptography.SHA256]::Create()
      return (($sha.ComputeHash($ssl.RemoteCertificate.GetRawCertData()) | ForEach-Object { $_.ToString("X2") }) -join "")
    } finally { $ssl.Dispose() }
  } finally { $tcp.Close() }
}
function Start-HaSetup([bool]$pwOk) {
  # Pair key on stdin only; nothing on the command line, on disk or in the log. A secondary pulls its first copy here.
  $ui.IStep.Text = $(if ($ui.RHaSec.IsChecked) { "High availability $Dot first sync from primary" } else { "High availability" })
  $inst = $ui.TInst.Text; $data = $ui.TData.Text
  $role = $(if ($ui.RHaSec.IsChecked) { "standby" } else { "active" })
  $a = "-m hhd ha-setup --ha-role $role --node $($ui.THaNode.Text.Trim())"
  if ($ui.THaPeer.Text.Trim()) { $a += " --peer-url $($ui.THaPeer.Text.Trim())" }
  if ($Script:HaThumb -and $Script:HaThumbUrl -eq $ui.THaPeer.Text.Trim()) { $a += " --peer-thumbprint $Script:HaThumb" }
  $psi = New-Object Diagnostics.ProcessStartInfo
  $psi.FileName = Join-Path $inst "venv\Scripts\python.exe"; $psi.Arguments = $a
  $psi.WorkingDirectory = Join-Path $inst "app"
  $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
  $psi.EnvironmentVariables["HHD_SERVICE"] = "1"
  $psi.EnvironmentVariables["HHD_CONFIG"] = Join-Path $data "appsettings.Local.json"
  $psi.EnvironmentVariables["HelpDesk__DataDirectory"] = Join-Path $data "data"
  try {
    $Script:HaProc = [Diagnostics.Process]::Start($psi)
    $Script:HaProc.StandardInput.WriteLine($ui.HaKey1.Password); $Script:HaProc.StandardInput.Close()
    $Script:HaOut = $Script:HaProc.StandardOutput.ReadToEndAsync(); $Script:HaErr = $Script:HaProc.StandardError.ReadToEndAsync()
  } catch {
    $ui.HaKey1.Clear(); $ui.HaKey2.Clear()
    Show-Finish $true 0 $pwOk "not set ($($_.Exception.Message))"; return
  }
  $ui.HaKey1.Clear(); $ui.HaKey2.Clear()
  $Script:HaT0 = Get-Date; $Script:HaPw = $pwOk
  $Script:HaTimer = New-Object Windows.Threading.DispatcherTimer
  $Script:HaTimer.Interval = [TimeSpan]::FromMilliseconds(500)
  $Script:HaTimer.Add_Tick({
    $p = $Script:HaProc
    if (-not $p.HasExited -and ((Get-Date) - $Script:HaT0).TotalMinutes -lt 30) { $ui.IPct.Text = "{0:N0} s" -f ((Get-Date) - $Script:HaT0).TotalSeconds; return }
    $Script:HaTimer.Stop()
    if (-not $p.HasExited) { try { $p.Kill() } catch { } }
    $out = ("$($Script:HaOut.Result) $($Script:HaErr.Result)" -replace '\s+', ' ').Trim()
    $code = $(if ($p.HasExited) { $p.ExitCode } else { -1 })
    $msg = switch ($code) { 0 { $(if ($ui.RHaSec.IsChecked) { "standby $Dot first sync done" } else { "primary (active)" }) } 3 { "standby $Dot first sync failed, retries every 60 s" } default { "not set (exit $code)" } }
    try { [IO.File]::AppendAllText($Script:LogPath, "`r`nHigh availability: $msg $Dot $out`r`n") } catch { }
    Add-Log "`r`nHigh availability: $msg $Dot $out`r`n"
    if ($code -in 0, 3) { try { Restart-Service -Name $ServiceName -ErrorAction Stop } catch { $msg += " $Dot restart the NovaHub service" } }
    Show-Finish $true 0 $Script:HaPw $msg
  })
  $Script:HaTimer.Start()
}
function Set-AdminPassword {
  # Password on stdin only; nothing on the command line, on disk or in the log.
  $inst = $ui.TInst.Text; $data = $ui.TData.Text
  $psi = New-Object Diagnostics.ProcessStartInfo
  $psi.FileName = Join-Path $inst "venv\Scripts\python.exe"
  $psi.Arguments = "-m hhd --set-admin-password"
  $psi.WorkingDirectory = Join-Path $inst "app"
  $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
  $psi.EnvironmentVariables["HHD_SERVICE"] = "1"
  $psi.EnvironmentVariables["HHD_CONFIG"] = Join-Path $data "appsettings.Local.json"
  $psi.EnvironmentVariables["HelpDesk__DataDirectory"] = Join-Path $data "data"
  $ok = $false; $msg = ""
  try {
    $p = [Diagnostics.Process]::Start($psi)
    $p.StandardInput.WriteLine($ui.Pw1.Password); $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEnd(); $err = $p.StandardError.ReadToEnd()
    if (-not $p.WaitForExit(60000)) { $p.Kill() }
    $ok = $p.ExitCode -eq 0
    $msg = "Admin password: $(if ($ok) { 'set' } else { 'not set (exit ' + $p.ExitCode + ') ' + ($err + ' ' + $out).Trim() })"
  } catch { $msg = "Admin password: not set ($($_.Exception.Message))" }
  $ui.Pw1.Clear(); $ui.Pw2.Clear()
  try { [IO.File]::AppendAllText($Script:LogPath, "`r`n$msg`r`n") } catch { }
  Add-Log "`r`n$msg`r`n"
  return $ok
}
function Show-Uninstalled([int]$code) {
  $Script:Busy = $false; $Script:Result = $(if ($code) { 1 } else { 0 })
  $ui.FRows.Children.Clear(); $ui.BtnOpen.Visibility = "Collapsed"
  $wiped = [bool]$ui.WWipe.IsChecked
  if ($code) {
    $ui.FMark.Background = New-Object Windows.Media.SolidColorBrush ([Windows.Media.Color]::FromRgb(0xB4, 0x23, 0x18)); $ui.FMarkT.Text = "!"
    $ui.FTitle.Text = "Uninstall failed"
    [void]$ui.FRows.Children.Add((New-Row "Exit code" "$code"))
  }
  else { $ui.FTitle.Text = "Nova Hub is uninstalled" }
  $say = { param($p) if (-not (Test-Path -LiteralPath $p)) { "deleted" } elseif ($code -and $wiped) { "not deleted $Dot $p" } else { "kept $Dot $p" } }
  [void]$ui.FRows.Children.Add((New-Row "Program folder" $(if (Test-Path -LiteralPath $State.InstallDir) { "not deleted $Dot $($State.InstallDir)" } else { "deleted" })))
  if ($State.DataDir) { [void]$ui.FRows.Children.Add((New-Row "Data folder" (& $say $State.DataDir))) }
  if ($Script:UnDb) { [void]$ui.FRows.Children.Add((New-Row "Database" (& $say $Script:UnDb))) }
  [void]$ui.FRows.Children.Add((New-Row "Log" $Script:LogPath))
  Show-Page 7
}
function Show-Finish([bool]$ok, [int]$code, [bool]$pwOk, [string]$haMsg = "") {
  $Script:Busy = $false
  $Script:Result = $(if ($ok) { 0 } else { 1 })
  $ui.FRows.Children.Clear()
  $port = $(if ($Upgrade -and $State.Port) { $State.Port } else { $ui.TPort.Text.Trim() })
  $Script:Url = "https://localhost:$port/"
  if ($ok) {
    $ui.FTitle.Text = $(if ($Upgrade) { "Nova Hub is upgraded" } else { "Nova Hub is installed" })
    [void]$ui.FRows.Children.Add((New-Row "Address" "https://$($env:COMPUTERNAME):$port/"))
    [void]$ui.FRows.Children.Add((New-Row "Data folder" $(if ($Upgrade) { $State.DataDir } else { $ui.TData.Text })))
    [void]$ui.FRows.Children.Add((New-Row "Database" (Get-HubDatabasePath $(if ($Upgrade) { $State.DataDir } else { $ui.TData.Text }))))
    [void]$ui.FRows.Children.Add((New-Row "Service" "NovaHub $Dot NT SERVICE\NovaHub"))
    if (-not $Upgrade) { [void]$ui.FRows.Children.Add((New-Row "Admin" $(if ($Script:HasUsers) { "admin $Dot existing password kept" } elseif ($pwOk) { "admin" } else { "not set $Dot use first-run page" }))) }
    if ($haMsg) { [void]$ui.FRows.Children.Add((New-Row "High availability" $haMsg)) }
  }
  else {
    $ui.FMark.Background = New-Object Windows.Media.SolidColorBrush ([Windows.Media.Color]::FromRgb(0xB4, 0x23, 0x18)); $ui.FMarkT.Text = "!"
    $ui.FTitle.Text = "Install failed"
    $ui.BtnOpen.Visibility = "Collapsed"
    [void]$ui.FRows.Children.Add((New-Row "Exit code" "$code"))
    [void]$ui.FRows.Children.Add((New-Row "Changes" "rolled back $Dot data folder kept"))
  }
  [void]$ui.FRows.Children.Add((New-Row "Log" $Script:LogPath))
  Show-Page 7
}

# --- events --------------------------------------------------------------------------------------------------------
$Script:UnDb = $(if ($Uninstall -and $State.DataDir) { try { Get-HubDatabasePath $State.DataDir } catch { "" } } else { "" })
$ui.WWipe.Add_Click({ $ui.WWipeWarn.Visibility = $(if ($ui.WWipe.IsChecked) { "Visible" } else { "Collapsed" }); Show-Page 0 })
$ui.WRepair.Add_Click({ $ui.BtnNext.IsEnabled = [bool]$ui.WRepair.IsChecked })
$ui.RStore.Add_Checked({ $ui.CCert.IsEnabled = $true; if (-not $ui.CCert.SelectedItem -and $ui.CCert.Items.Count) { $ui.CCert.SelectedIndex = 0 } })
$ui.RSelf.Add_Checked({ $ui.CCert.IsEnabled = $false })
$ui.TData.Add_TextChanged({ Update-DataInfo })
$ui.TDb.Add_TextChanged({ if (-not $Script:DbSync) { $Script:DbEdited = $true; Update-DataInfo } })
$haShow = {
  $on = -not $ui.RHaOff.IsChecked
  $ui.HaBox.Visibility = $(if ($on) { "Visible" } else { "Collapsed" })
  $ui.LHaPeer.Text = $(if ($ui.RHaSec.IsChecked) { "Primary address" } else { "Secondary address (optional)" })
  $ui.BtnHaCert.Visibility = $(if ($ui.RHaSec.IsChecked) { "Visible" } else { "Collapsed" })
  $ui.EHa.Text = ""
}
foreach ($r in @("RHaOff", "RHaPri", "RHaSec")) { $ui[$r].Add_Checked($haShow) }
$ui.THaPeer.Add_TextChanged({ if ($ui.THaPeer.Text.Trim().TrimEnd('/') -ne $Script:HaThumbUrl) { $ui.LHaThumb.Text = "" } })
$ui.BtnHaCert.Add_Click({
  $u = $ui.THaPeer.Text.Trim().TrimEnd('/'); $ui.EHa.Text = ""; $ui.LHaThumb.Text = ""; $Script:HaThumb = ""
  if ($u -notmatch '^https://[A-Za-z0-9.-]+(:\d{1,5})?$') { $ui.EHa.Text = "Address must look like https://server:port"; return }
  $win.Cursor = [Windows.Input.Cursors]::Wait
  try { $Script:HaThumb = Get-HubPeerThumbprint $u; $Script:HaThumbUrl = $u; $ui.LHaThumb.Text = $Script:HaThumb; $ui.LHaThumb.ToolTip = $Script:HaThumb }
  catch { $ui.EHa.Text = "Can't read the primary certificate: $($_.Exception.Message)" }
  finally { $win.Cursor = $null }
})
foreach ($pair in @(@("BtnInstBrowse", "TInst"), @("BtnDataBrowse", "TData"), @("BtnDbBrowse", "TDb"))) {
  $box = $ui[$pair[1]]
  $ui[$pair[0]].Add_Click({
    $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.ShowNewFolderButton = $true
    $d.SelectedPath = $box.Text
    if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $box.Text = $d.SelectedPath }
  }.GetNewClosure())
}
$ui.BtnNext.Add_Click({
  $p = $Script:Page
  if ($p -eq 7) { $win.Close(); return }
  if (-not (Confirm-Page $p)) { return }
  $vis = Get-Visible
  $next = $vis[[Array]::IndexOf($vis, $p) + 1]
  if ($next -eq 6) { Start-Install } else { Show-Page $next }
})
$ui.BtnBack.Add_Click({ $vis = Get-Visible; $i = [Array]::IndexOf($vis, $Script:Page); if ($i -gt 0) { Show-Page $vis[$i - 1] } })
$ui.BtnCancel.Add_Click({ $win.Close() })
$ui.BtnOpen.Add_Click({ Start-Process $Script:Url })
$ui.BtnLog.Add_Click({ if ($Script:LogPath -and (Test-Path -LiteralPath $Script:LogPath)) { Start-Process notepad.exe -ArgumentList (Q $Script:LogPath) } })
$win.Add_Closing({ param($s, $e) if ($Script:Busy) { $e.Cancel = $true } })

# --- snapshot mode (screenshots; installs nothing) --------------------------------------------------------------------
if ($Snapshot) {
  New-Item -ItemType Directory -Path $Snapshot -Force | Out-Null
  $root = $win.Content
  foreach ($pg in @($SnapshotPages -split "[,; ]+" | Where-Object { $_ } | ForEach-Object { [int]$_ })) {
    if ($pg -eq 7 -and $Uninstall) { Show-Uninstalled 0 } else { Show-Page $pg }
    if ($pg -eq 6) { $ui.IStep.Text = "Folders and files"; $ui.IBar.Value = 15; $ui.IPct.Text = "15%"; Add-Log "==> Install NovaHub`r`n==> Folders and files`r`n" }
    if ($pg -eq 8) { $ui.RHaSec.IsChecked = $true; $ui.THaPeer.Text = "https://hub-node-a.example.local:9443"; $ui.LHaThumb.Text = "7A1F0C9E3B5D2A8C4E6F1B0D9C8A7E6F5D4C3B2A1908F7E6D5C4B3A29180F7E6" }
    $w = [int]$win.Width; $h = [int]$win.Height - 32
    $root.Measure((New-Object Windows.Size($w, $h))); $root.Arrange((New-Object Windows.Rect(0, 0, $w, $h))); $root.UpdateLayout()
    $rtb = New-Object Windows.Media.Imaging.RenderTargetBitmap($w, $h, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
    $rtb.Render($root)
    $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
    $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
    $f = Join-Path $Snapshot ("installer-page{0}.png" -f $pg)
    $fs = [IO.File]::Create($f); try { $enc.Save($fs) } finally { $fs.Dispose() }
    Write-Host "Saved $f"
  }
  exit 0
}

# The PowerShell window behind this one is hidden once the setup window is up (never before, so a failure stays visible).
$win.Add_ContentRendered({
  try {
    $cw = Add-Type -Name "HubConsole$([Guid]::NewGuid().ToString('N').Substring(0, 8))" -Namespace NovaHub -PassThru -MemberDefinition '[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);'
    [void]$cw::ShowWindow($cw::GetConsoleWindow(), 0)
  } catch { }
})
Show-Page 0
[void]$win.ShowDialog()
exit $Script:Result
