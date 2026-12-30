packer {
  required_version = "= 1.16.0"
  required_plugins {
    vsphere = {
      source  = "github.com/vmware/vsphere"
      version = "= 2.5.0"
    }
  }
}

variable "rocky_iso" {
  type        = string
  description = "Local path to the approved Rocky Linux 10 DVD ISO."
}

variable "hub_payload" {
  type        = string
  description = "Local path to nova-hub-payload.tar.gz."
  validation {
    condition     = basename(var.hub_payload) == "nova-hub-payload.tar.gz"
    error_message = "The Hub payload must be named nova-hub-payload.tar.gz."
  }
}

variable "hub_payload_sha256" {
  type        = string
  description = "SHA-256 of the Hub payload, computed by Build-NovaHubAppliance.ps1."
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.hub_payload_sha256))
    error_message = "The Hub payload hash must be 64 lower-case hexadecimal characters."
  }
}

variable "output_directory" {
  type        = string
  description = "New folder for the exported OVF and its SHA-256 manifest."
}

variable "vm_name" {
  type    = string
  default = "nova-hub-rocky10"
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,62}$", var.vm_name))
    error_message = "The VM name must be lower-case letters, digits and hyphens."
  }
}

variable "vsphere_server" {
  type    = string
  default = env("HHD_PACKER_VSPHERE_SERVER")
}

variable "vsphere_username" {
  type    = string
  default = env("HHD_PACKER_VSPHERE_USERNAME")
}

variable "vsphere_password_file" {
  type    = string
  default = env("HHD_PACKER_VSPHERE_PASSWORD_FILE")
}

variable "vsphere_datacenter" {
  type    = string
  default = env("HHD_PACKER_VSPHERE_DATACENTER")
}

variable "vsphere_cluster" {
  type    = string
  default = env("HHD_PACKER_VSPHERE_CLUSTER")
}

variable "vsphere_datastore" {
  type    = string
  default = env("HHD_PACKER_VSPHERE_DATASTORE")
}

variable "vsphere_network" {
  type    = string
  default = env("HHD_PACKER_VSPHERE_NETWORK")
}

variable "approved_sources_file" {
  type        = string
  description = "Path to approved-sources JSON (Build may pass a temp merge; never commit real hosts)."
  default     = ""
}

locals {
  approved_path = trimspace(var.approved_sources_file) != "" ? var.approved_sources_file : "${path.root}/../approved-sources.json"
  approved      = jsondecode(file(local.approved_path))
  iso_name      = local.approved.rockyLinux10.isoFilename
  iso_sha256    = lower(local.approved.rockyLinux10.isoSha256)

  # Unapproved inputs resolve to null so the builder refuses to start.
  vcenter_match  = [for s in local.approved.approvedVsphereServers : s if lower(trimspace(s)) == lower(trimspace(var.vsphere_server))]
  vcenter_server = length(local.vcenter_match) > 0 ? local.vcenter_match[0] : null
  iso_url        = local.iso_name != "" && basename(var.rocky_iso) == local.iso_name ? var.rocky_iso : null
  iso_checksum   = can(regex("^[0-9a-f]{64}$", local.iso_sha256)) ? "sha256:${local.iso_sha256}" : null

  appliance = "${path.root}/.."
}

local "vsphere_password" {
  expression = trimspace(file(var.vsphere_password_file))
  sensitive  = true
}

source "vsphere-iso" "nova-hub" {
  vcenter_server      = local.vcenter_server
  username            = var.vsphere_username
  password            = local.vsphere_password
  insecure_connection = false
  datacenter          = var.vsphere_datacenter
  cluster             = var.vsphere_cluster
  datastore           = var.vsphere_datastore

  vm_name       = var.vm_name
  guest_os_type = "rhel9_64Guest"
  firmware      = "efi-secure"
  CPUs          = 4
  RAM           = 8192
  notes         = "Nova Hub appliance (Rocky Linux 10)"

  disk_controller_type = ["pvscsi"]
  storage {
    disk_size             = 40960
    disk_thin_provisioned = true
  }
  storage {
    disk_size             = 81920
    disk_thin_provisioned = true
  }
  network_adapters {
    network      = var.vsphere_network
    network_card = "vmxnet3"
  }

  configuration_parameters = {
    "isolation.tools.copy.disable"       = "TRUE"
    "isolation.tools.paste.disable"      = "TRUE"
    "isolation.tools.diskShrink.disable" = "TRUE"
    "isolation.tools.diskWiper.disable"  = "TRUE"
    "RemoteDisplay.maxConnections"       = "1"
    "tools.setInfo.sizeLimit"            = "1048576"
  }

  iso_url      = local.iso_url
  iso_checksum = local.iso_checksum
  remove_cdrom = true

  cd_label = "OEMDRV"
  cd_files = [
    "${local.appliance}/kickstart/ks.cfg",
    "${local.appliance}/systemd/nova-hub.service",
    "${local.appliance}/systemd/nova-hub-firstboot.service",
    "${local.appliance}/systemd/nova-hub-accounts.service",
    "${local.appliance}/systemd/nova-hub-tls.service",
    "${local.appliance}/systemd/nova-hub-tls.path",
    "${local.appliance}/systemd/nova-hub-keys.service",
    "${local.appliance}/systemd/nova-hub-tls-init.service",
    "${local.appliance}/systemd/nova-hub-console.service",
    "${local.appliance}/firewalld/nova-hub.xml",
    "${local.appliance}/selinux/nova_hub.te",
    "${local.appliance}/selinux/nova_hub.fc",
    var.hub_payload,
  ]
  cd_content = {
    "nova-hub-payload.sha256" = "${var.hub_payload_sha256}  nova-hub-payload.tar.gz\n"
  }

  boot_wait    = "5s"
  boot_command = ["<up>e<down><down><end> inst.text inst.nosave=all inst.ks=hd:LABEL=OEMDRV:/ks.cfg<leftCtrlOn>x<leftCtrlOff>"]

  communicator         = "none"
  shutdown_timeout     = "90m"
  destroy              = true
  remote_cache_cleanup = true

  export {
    output_directory = var.output_directory
    # 0750. Plugin 2.5.0 only defaults this off Windows and dereferences it unset on Windows.
    directory_permission = 488
    force                = false
    image_files          = false
    manifest             = "sha256"
  }
}

build {
  sources = ["source.vsphere-iso.nova-hub"]
}
