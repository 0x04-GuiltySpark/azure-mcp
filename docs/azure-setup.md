# Optional Azure identity and RBAC setup

**Stop here if you already have a suitable Microsoft Entra application, read-only Azure RBAC role assignment and matching RSA certificate/private-key PEM.** [Add them in the web interface](../README.md#configure-azure-authentication) instead. The commands below create Azure resources and are not needed when reusing existing credentials.

Start in a private temporary directory on a machine with Azure CLI and OpenSSL. Creating resources requires Microsoft Entra application/service-principal permissions and Azure role-definition/assignment permissions. Set the target subscription first:

```bash
umask 077
mkdir -p certificates
subscription_name="<subscription-name>"
subscription_id="$(az account show --subscription "$subscription_name" --query id -o tsv)"
tenant_id="$(az account show --subscription "$subscription_id" --query tenantId -o tsv)"
scope="/subscriptions/${subscription_id}"
```

First check for existing custom roles and Entra applications:

```bash
az role definition list --subscription "$subscription_id" --custom-role-only true \
  --query '[].{name:roleName,id:id}' -o table
az ad app list --all --query '[].{name:displayName,client_id:appId}' -o table
```

Reuse a suitable role by setting `role_id` to its ID and skipping role creation. Reuse an existing application by setting `client_id` to its application ID and `principal_id="$(az ad sp show --id "$client_id" --query id -o tsv)"`. Create only the missing resources.

## Create a custom read-only role

Create a [custom Azure role](https://learn.microsoft.com/en-us/azure/role-based-access-control/custom-roles-cli) granting only the metadata reads you need. Edit `Actions` before creating it, keep permissions strictly to explicit `/read` operations, and leave `DataActions` empty. `Microsoft.Resources/subscriptions/read` is required so `azure_open_session` can verify the subscription and tenant. Additional RBAC permissions only enable operations already present in the reviewed MCP catalogue (you can check a list of candidate `/read` actions offline with `azure_audit_permissions`).

```bash
cat > role.json <<EOF_ROLE
{
  "Name": "AzureMCPReadOnly-${subscription_id}",
  "IsCustom": true,
  "Description": "Selected infrastructure metadata reads for Azure MCP",
  "Actions": [
    "Microsoft.Resources/subscriptions/read",
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.Compute/virtualMachines/read",
    "Microsoft.Compute/virtualMachines/instanceView/read"
  ],
  "NotActions": [],
  "DataActions": [],
  "NotDataActions": [],
  "AssignableScopes": ["${scope}"]
}
EOF_ROLE
role_id="$(az role definition create \
  --subscription "$subscription_id" --role-definition role.json \
  --query id -o tsv)"
```

## Create a Microsoft Entra application and service principal

Skip this block when reusing an existing application and service principal.

```bash
client_id="$(az ad app create --display-name "azure-mcp-${subscription_id}" \
  --sign-in-audience AzureADMyOrg --query appId -o tsv)"
principal_id="$(az ad sp create --id "$client_id" --query id -o tsv)"
```

## Generate and upload an RSA certificate

Skip this block if you already have a valid matching PEM. Do not overwrite existing certificate files.

```bash
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
  -subj '/CN=azure-mcp' \
  -keyout "certificates/${subscription_name}.key" \
  -out "certificates/${subscription_name}.crt"
cat "certificates/${subscription_name}.key" \
  "certificates/${subscription_name}.crt" > "certificates/${subscription_name}.pem"
chmod 600 "certificates/${subscription_name}.key" "certificates/${subscription_name}.pem"
az ad app credential reset --id "$client_id" --append \
  --cert "@certificates/${subscription_name}.crt" \
  --display-name azure-mcp --output none
```

Only the public `.crt` file is uploaded to Microsoft Entra. Upload the combined `.pem` in the web interface, keep a secure backup in your password manager, then delete the local `.key` and `.pem` files.

## Assign the role

Confirm the service principal does not already hold the required assignment:

```bash
az role assignment list --subscription "$subscription_id" \
  --assignee-object-id "$principal_id" --include-inherited --all \
  --fill-principal-name false \
  --query '[].{Role:roleDefinitionName,Scope:scope}' -o table
```

If missing, create the role assignment:

```bash
az role assignment create --subscription "$subscription_id" \
  --assignee-object-id "$principal_id" --assignee-principal-type ServicePrincipal \
  --role "$role_id" --scope "$scope" --output none
```

## Renew a certificate

Profile discovery, session metadata and read responses report the certificate's expiry date and remaining days. From 30 days before expiry, tool responses include `CERTIFICATE_EXPIRING` warnings with renewal steps. After expiry, profiles remain discoverable, but opening sessions or running reads returns `CERTIFICATE_EXPIRED`. These checks inspect the stored certificate's `not_valid_after` timestamp rather than Entra credential revocation.

Using the client ID shown for the affected certificate in the web interface, generate a replacement RSA key and certificate in a private temporary directory and upload only the public certificate with `--append` ([`az ad app credential reset`](https://learn.microsoft.com/en-us/cli/azure/ad/app/credential#az-ad-app-credential-reset)). This preserves the existing Entra application, service principal and Azure RBAC role assignments:

```bash
umask 077
mkdir -p certificates
client_id="<existing application/client ID>"
renewal_name="reader-$(openssl rand -hex 8)"
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
  -subj '/CN=azure-mcp' \
  -keyout "certificates/${renewal_name}.key" \
  -out "certificates/${renewal_name}.crt"
cat "certificates/${renewal_name}.key" "certificates/${renewal_name}.crt" \
  > "certificates/${renewal_name}.pem"
chmod 600 "certificates/${renewal_name}.key" "certificates/${renewal_name}.pem"
az ad app credential reset --id "$client_id" --append \
  --cert "@certificates/${renewal_name}.crt" \
  --display-name "$renewal_name" --output none
```

After the upload succeeds, open the web interface, choose **Replace certificate** and select the new `.pem` file. If several profiles share this application, tick each one to update them together. Keep a secure backup of the PEM and delete the local `.key` and `.pem` files. Close and reopen the affected MCP sessions; existing sessions keep the certificate they started with. Once everything uses the new certificate, remove the old one from the Entra application.
