# Storage for patient document uploads.
resource "azurerm_storage_account" "uploads" {
  name                     = "clinicuploads"
  resource_group_name      = "clinic-rg"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_2"
}
