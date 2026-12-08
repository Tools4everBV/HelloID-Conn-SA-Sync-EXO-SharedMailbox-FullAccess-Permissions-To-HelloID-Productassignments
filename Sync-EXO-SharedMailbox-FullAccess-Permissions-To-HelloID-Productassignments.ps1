#####################################################
# HelloID-Conn-SA-Sync-EXO-SharedMailbox-FullAccess-Permissions-To-HelloID-Productassignments
#
# Version: 1.3.0
#
# Synchronizes the Full Access permissions to Exchange Online Shared Mailboxes to HelloID Self service Productassignments.
# Products are linked to a shared mailbox via the product SKU: [productSkuPrefix + Guid of the shared mailbox].
#
# Requirements: HelloID agent (on-premises) with the ExchangeOnlineManagement module and an Entra ID app registration with certificate (Exchange.ManageAsApp).
#####################################################
$VerbosePreference = "SilentlyContinue"
$informationPreference = "Continue"
$WarningPreference = "Continue"

# Set TLS to accept TLS, TLS 1.1 and TLS 1.2
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls12

######################################################################################
# Connection Configuration - Set up connection credentials
######################################################################################
# HelloID API connection (required)
$helloIDPortalBaseUrl = $portalBaseUrl # When running from HelloID, set from default Global Variable
$helloIDPortalApiKey = $portalApiKey # When running from HelloID, set from default Global Variable
$helloIDPortalApiSecret = $portalApiSecret # When running from HelloID, set from default Global Variable

# Exchange Online (required) - Make sure to create the Global variables below in HelloID. They are used directly by the script
# $EntraIdOrganization = "" # Set from Global Variable
# $EntraIdAppId = "" # Set from Global Variable
# $EntraIdCertificateBase64String = "" # Set from Global Variable
# $EntraIdCertificatePassword = "" # Set from Global Variable
######################################################################################

######################################################################################
# Script Behavior - Change only when testing/troubleshooting
######################################################################################
$dryRun = $true # If $true, shows what would happen without making changes. Set to $false to actually perform actions
$verboseLogging = $false # If $true, logs every action (generates lots of log data)

# Test run settings - Limit the run to a few products (useful for testing). Only these products are queried, granted and revoked.
$testRun = $false # If $true, the scope is limited with the settings below and every planned change is logged
$testRunProducts = @() # Optional, product SKUs or product names to test. Example: @("Shared Mailbox Foo"). When empty, the first $testRunMaxProducts products are used
$testRunMaxProducts = 1 # Maximum number of products in a test run when $testRunProducts is empty (minimum 1)
######################################################################################

######################################################################################
# Safety thresholds
######################################################################################
# The run is blocked (nothing is changed) when the number of planned changes is at or above the threshold ( $null = no limit, 0 = always blocked )
# With $dryRun = $true a warning is logged instead of blocking, so the effect can be checked
$grantThreshold = 1000 # Number of productassignments to grant
$revokeThreshold = 500 # Number of productassignments to revoke
######################################################################################

######################################################################################
# Source Data Selection - Which products and shared mailboxes to sync
######################################################################################
# HelloID Self service Product Configuration
$productSkuPrefix = "SHRDMBX" # The product SKU is [prefix + Guid of the shared mailbox]. Only products with this prefix are in scope ($null or empty = no prefix)
$powerShellActionName = "Grant-FullAccessPermissionToMailbox" # Name of the grant action of the products (only used when $checkProductActions = $true)

# $true: only enabled products are in scope (productassignments of disabled products are not synchronized, so they are neither granted nor revoked)
# $false: enabled and disabled products are in scope
$onlyEnabledProducts = $true

# $true: the actions of every product are queried (one API call per product) and only products with the action [$powerShellActionName] are in scope
# $false: every product with the SKU prefix is in scope without querying its actions (faster, there is no check that the grant action exists)
$checkProductActions = $true

# Exchange Online Configuration
$exchangeMailboxesFilter = "DisplayName -like 'shared-*'" # Optional, when no filter is provided ($exchangeMailboxesFilter = $null), all shared mailboxes will be queried
$exchangeOnlineCommands = @(
    "Get-User"
    , "Get-EXOMailbox"
    , "Get-EXOMailboxPermission"
) # Fixed list of commands required by script - only change when missing commands

# Correlation Configuration
# The name of the property of HelloID users to match to EXO users - value has to match the value of the property specified in $exoUserCorrelationProperty
$helloIDUserCorrelationProperty = "username"
# The name of the property of EXO users to match to HelloID users - value has to match the value of the property specified in $helloIDUserCorrelationProperty
$exoUserCorrelationProperty = "userPrincipalName"
######################################################################################

switch ($verboseLogging) {
    $true { $VerbosePreference = "Continue" }
    $false { $VerbosePreference = "SilentlyContinue" }
}

#region functions
function Write-StatusMessage {
    <#
    .SYNOPSIS
    Writes a status message to the appropriate logging system.

    .DESCRIPTION
    When running locally: Uses native PowerShell cmdlets (Write-Information, Write-Warning, Write-Error)
    When running in HelloID: Uses HelloID's native Hid-Write-Status function
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Message,

        [Parameter(Mandatory = $true)]
        [String]
        $Event
    )

    if ($null -eq $portalBaseUrl) {
        # Running locally - use native PowerShell cmdlets
        switch ($Event) {
            "Information" { Write-Information ($Message) -InformationAction Continue }
            "Warning" { Write-Warning ($Message) -WarningAction Continue }
            "Success" { Write-Information ($Message) -InformationAction Continue }
            "Error" { Write-Error ($Message) -ErrorAction Continue }
            "Critical" { Write-Error ($Message) -ErrorAction Continue }
            "Failed" { Write-Error ($Message) -ErrorAction Continue }
        }
    }
    else {
        # Running in HelloID - use native HelloID function
        Hid-Write-Status -Message $Message -Event $Event
    }
}

function Write-SummaryMessage {
    <#
    .SYNOPSIS
    Writes a summary message to the appropriate logging system.

    .DESCRIPTION
    When running locally: Uses native PowerShell cmdlets (Write-Information, Write-Warning, Write-Error)
    When running in HelloID: Uses HelloID's native Hid-Write-Summary function
    #>
    [cmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Message,

        [Parameter(Mandatory = $true)]
        [String]
        $Event
    )

    if ($null -eq $portalBaseUrl) {
        # Running locally - use native PowerShell cmdlets
        switch ($Event) {
            "Information" { Write-Information ($Message) -InformationAction Continue }
            "Warning" { Write-Warning ($Message) -WarningAction Continue }
            "Success" { Write-Information ($Message) -InformationAction Continue }
            "Error" { Write-Error ($Message) -ErrorAction Continue }
            "Critical" { Write-Error ($Message) -ErrorAction Continue }
            "Failed" { Write-Error ($Message) -ErrorAction Continue }
        }
    }
    else {
        # Running in HelloID - use native HelloID function
        Hid-Write-Summary -Message $Message -Event $Event
    }
}

function Resolve-HelloIDError {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]
        $ErrorObject
    )
    process {
        $httpErrorObj = [PSCustomObject]@{
            ScriptLineNumber = $ErrorObject.InvocationInfo.ScriptLineNumber
            Line             = $ErrorObject.InvocationInfo.Line
            ErrorDetails     = $ErrorObject.Exception.Message
            FriendlyMessage  = $ErrorObject.Exception.Message
        }
        if (-not [string]::IsNullOrEmpty($ErrorObject.ErrorDetails.Message)) {
            $httpErrorObj.ErrorDetails = $ErrorObject.ErrorDetails.Message
        }
        elseif ($ErrorObject.Exception.GetType().FullName -eq "System.Net.WebException") {
            if ($null -ne $ErrorObject.Exception.Response) {
                $streamReaderResponse = [System.IO.StreamReader]::new($ErrorObject.Exception.Response.GetResponseStream()).ReadToEnd()
                if (-not [string]::IsNullOrEmpty($streamReaderResponse)) {
                    $httpErrorObj.ErrorDetails = $streamReaderResponse
                }
            }
        }
        try {
            $errorDetailsObject = ($httpErrorObj.ErrorDetails | ConvertFrom-Json)
            # error message can be either in [resultMsg] or [message] or [textResult] or [error]
            if ([bool]($errorDetailsObject.PSobject.Properties.name -eq "resultMsg")) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.resultMsg
            }
            elseif ([bool]($errorDetailsObject.PSobject.Properties.name -eq "message")) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.message
            }
            elseif ([bool]($errorDetailsObject.PSobject.Properties.name -eq "textResult")) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.textResult
            }
            elseif ([bool]($errorDetailsObject.PSobject.Properties.name -eq "error")) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.error
            }
            else {
                $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails # Temporarily assignment
            }
        }
        catch {
            $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails
        }
        Write-Output $httpErrorObj
    }
}

function Invoke-HelloIDRestMethod {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Method,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Uri,

        [object]
        $Body,

        [string]
        $ContentType = "application/json",

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]
        $Headers,

        [Parameter()]
        [Boolean]
        $UsePaging = $false,

        [Parameter()]
        [Int]
        $Skip = 0,

        [Parameter()]
        [Int]
        $Take = 1000
    )

    process {
        try {
            $splatParams = @{
                Uri             = $Uri
                Headers         = $Headers
                Method          = $Method
                ContentType     = $ContentType
                UseBasicParsing = $true
                Verbose         = $false
                ErrorAction     = "Stop"
            }

            if ($Body) {
                $splatParams["Body"] = ([System.Text.Encoding]::UTF8.GetBytes($Body))
            }

            if ($UsePaging -eq $true) {
                $result = [System.Collections.ArrayList]@()
                $startUri = $splatParams.Uri
                do {
                    # Determine separator based on whether URI already contains query parameters
                    $separator = if ($startUri -match '\?') { '&' } else { '?' }
                    $splatParams["Uri"] = $startUri + "$($separator)take=$($take)&skip=$($skip)"
                    $response = (Invoke-RestMethod @splatParams)
                    if ([bool]($response.PSobject.Properties.name -eq "data")) {
                        $response = $response.data
                    }
                    if ([bool]($response.PSobject.Properties.name -eq "pageData")) {
                        $response = $response.pageData
                    }
                    if ($response -is [array]) {
                        [void]$result.AddRange($response)
                    }
                    else {
                        [void]$result.Add($response)
                    }

                    $skip += $take
                } while (($response | Measure-Object).Count -eq $take)
            }
            else {
                $result = Invoke-RestMethod @splatParams
            }

            Write-Output $result
        }
        catch {
            throw $_
        }
    }
}

function Resolve-ErrorMessage {
    <#
    .SYNOPSIS
    Translates an error into a warning message (technical details) and an error message (for the summary).
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]
        $ErrorObject,

        [Parameter(Mandatory)]
        [string]
        $ActionMessage
    )
    process {
        if ($($ErrorObject.Exception.GetType().FullName -eq "Microsoft.PowerShell.Commands.HttpResponseException") -or
            $($ErrorObject.Exception.GetType().FullName -eq "System.Net.WebException")) {
            $errorObj = Resolve-HelloIDError -ErrorObject $ErrorObject
            $warningMessage = "Error at Line '$($errorObj.ScriptLineNumber)': $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
            $errorMessage = "Error $($ActionMessage). Error: $($errorObj.FriendlyMessage)"
        }
        else {
            $warningMessage = "Error at Line '$($ErrorObject.InvocationInfo.ScriptLineNumber)': $($ErrorObject.InvocationInfo.Line). Error: $($ErrorObject.Exception.Message)"
            $errorMessage = "Error $($ActionMessage). Error: $($ErrorObject.Exception.Message)"
        }

        Write-Output ([PSCustomObject]@{
                WarningMessage = $warningMessage
                ErrorMessage   = $errorMessage
            })
    }
}

function Get-MSEntraCertificate {
    [CmdletBinding()]
    param()
    try {
        $rawCertificate = [system.convert]::FromBase64String($EntraIdCertificateBase64String)
        $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($rawCertificate, $EntraIdCertificatePassword, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
        Write-Output $certificate
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
#endregion functions

#region script
try {
    #region Initialize and validate
    $actionMessage = "validating configuration"

    Write-StatusMessage -Event Information -Message "Starting synchronization of Exchange Online Shared Mailbox Full Access permissions to HelloID Self service Productassignments"

    if ($dryRun -eq $true) {
        Write-StatusMessage -Event Warning -Message "DryRun is enabled: no changes will be made"
    }

    if ([string]::IsNullOrEmpty($helloIDPortalBaseUrl) -or [string]::IsNullOrEmpty($helloIDPortalApiKey) -or [string]::IsNullOrEmpty($helloIDPortalApiSecret)) {
        throw "The HelloID API connection is not configured. Make sure the HelloID portal base url, API key and API secret are set"
    }

    if ([string]::IsNullOrEmpty($EntraIdOrganization) -or [string]::IsNullOrEmpty($EntraIdAppId) -or [string]::IsNullOrEmpty($EntraIdCertificateBase64String)) {
        throw "The Exchange Online connection is not configured. Make sure EntraIdOrganization, EntraIdAppId, EntraIdCertificateBase64String and EntraIdCertificatePassword are set"
    }

    if ($checkProductActions -eq $true -and [string]::IsNullOrEmpty($powerShellActionName)) {
        throw "powerShellActionName must be configured when checkProductActions is enabled"
    }

    if ([string]::IsNullOrEmpty($helloIDUserCorrelationProperty) -or [string]::IsNullOrEmpty($exoUserCorrelationProperty)) {
        throw "helloIDUserCorrelationProperty and exoUserCorrelationProperty must be configured"
    }

    if ($testRun -eq $true) {
        Write-StatusMessage -Event Warning -Message "Test run is enabled: the scope is limited to the configured products"

        if (($testRunProducts | Measure-Object).Count -eq 0 -and ($testRunMaxProducts -isnot [int] -or $testRunMaxProducts -lt 1)) {
            throw "testRunMaxProducts must be a number of 1 or higher when testRunProducts is empty"
        }
    }

    $helloIDPortalBaseUrl = "$helloIDPortalBaseUrl".TrimEnd("/")

    # Create authorization headers with HelloID API key
    $actionMessage = "creating authorization headers with HelloID API key"

    $pair = "$($helloIDPortalApiKey):$($helloIDPortalApiSecret)"
    $base64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pair))
    $helloIDHeaders = @{ "authorization" = "Basic $base64" }

    Write-Verbose "Created authorization headers with HelloID API key"
    #endregion Initialize and validate

    #region Get HelloID data
    Write-StatusMessage -Event Information -Message "------[HelloID]------"

    # Get HelloID Self service products
    $actionMessage = "querying Self service products from HelloID"

    $getHelloIDProductsSplatParams = @{
        Uri     = "$($helloIDPortalBaseUrl)/api/v1/selfservice/products"
        Method  = "GET"
        Headers = $helloIDHeaders
    }
    $helloIDSelfServiceProducts = Invoke-HelloIDRestMethod @getHelloIDProductsSplatParams

    Write-StatusMessage -Event Success -Message "Successfully queried Self service products from HelloID. Result count: $(($helloIDSelfServiceProducts | Measure-Object).Count)"

    # Filter for products with specified SKU prefix
    $actionMessage = "filtering products with specified SKU prefix [$productSkuPrefix]"

    $helloIDSelfServiceProductsInScope = @($helloIDSelfServiceProducts | Where-Object { $_.code -like "$productSkuPrefix*" -and ($onlyEnabledProducts -ne $true -or $_.isEnabled -eq $true) })

    if ($testRun -eq $true -and ($testRunProducts | Measure-Object).Count -ge 1) {
        $helloIDSelfServiceProductsInScope = @($helloIDSelfServiceProductsInScope | Where-Object { $_.code -in $testRunProducts -or $_.name -in $testRunProducts })
    }

    Write-StatusMessage -Event Success -Message "Successfully filtered Self service products with SKU prefix [$productSkuPrefix] (only enabled products: $onlyEnabledProducts). Result count: $(($helloIDSelfServiceProductsInScope | Measure-Object).Count)"

    # Get HelloID users
    $actionMessage = "querying users from HelloID"

    $getHelloIDUsersSplatParams = @{
        Uri       = "$($helloIDPortalBaseUrl)/api/v1/users"
        Method    = "GET"
        Headers   = $helloIDHeaders
        UsePaging = $true
    }
    $helloIDUsers = Invoke-HelloIDRestMethod @getHelloIDUsersSplatParams

    $helloIDUsers = @($helloIDUsers | Where-Object { $_.isDeleted -ne $true })

    # Create indexed hashtable for fast user lookups (hashtable keys are case-insensitive, the first user wins when a value is not unique)
    $helloIDUsersGrouped = @{}
    foreach ($helloIDUser in $helloIDUsers) {
        $helloIDUserCorrelationValue = "$($helloIDUser.$helloIDUserCorrelationProperty)"
        if ([string]::IsNullOrEmpty($helloIDUserCorrelationValue)) {
            continue
        }

        if ($helloIDUsersGrouped.ContainsKey($helloIDUserCorrelationValue)) {
            Write-Verbose "Multiple HelloID users found with $helloIDUserCorrelationProperty [$helloIDUserCorrelationValue]. Only the first one is used"
        }
        else {
            $helloIDUsersGrouped[$helloIDUserCorrelationValue] = $helloIDUser
        }
    }

    Write-StatusMessage -Event Success -Message "Successfully queried users from HelloID (after filtering out deleted users). Result count: $(($helloIDUsers | Measure-Object).Count)"

    # Get actions of the products, only products with the specified grant action are in scope
    $actionMessage = "querying actions of the Self service products from HelloID"

    $productsInScope = [System.Collections.Generic.List[object]]::New()
    foreach ($helloIDSelfServiceProductInScope in $helloIDSelfServiceProductsInScope) {
        $productHasAction = $true
        if ($checkProductActions -eq $true) {
            $actionMessage = "querying actions of Self service product [$($helloIDSelfServiceProductInScope.name)] with GUID [$($helloIDSelfServiceProductInScope.selfServiceProductGUID)] from HelloID"

            $getHelloIDProductSplatParams = @{
                Uri     = "$($helloIDPortalBaseUrl)/api/v1/products/$($helloIDSelfServiceProductInScope.selfServiceProductGUID)"
                Method  = "GET"
                Headers = $helloIDHeaders
            }
            $helloIDSelfServiceProduct = Invoke-HelloIDRestMethod @getHelloIDProductSplatParams

            # Check the actions of all "grant" states
            $helloIDSelfServiceProductActions = @($helloIDSelfServiceProduct.onRequest) + @($helloIDSelfServiceProduct.onApprove)
            $productHasAction = $powerShellActionName -in $helloIDSelfServiceProductActions.name
        }

        if ($productHasAction -eq $true) {
            [void]$productsInScope.Add([PSCustomObject]@{
                    productId = "$($helloIDSelfServiceProductInScope.selfServiceProductGUID)"
                    name      = $helloIDSelfServiceProductInScope.name
                    code      = $helloIDSelfServiceProductInScope.code
                })
        }
        else {
            Write-Verbose "Self service product [$($helloIDSelfServiceProductInScope.name)] has no action with name [$powerShellActionName] and is out of scope"
        }

        if ($testRun -eq $true -and ($testRunProducts | Measure-Object).Count -eq 0 -and $productsInScope.Count -ge $testRunMaxProducts) {
            break
        }
    }

    if ($testRun -eq $true) {
        Write-StatusMessage -Event Warning -Message "Test run: limited to [$($productsInScope.Count)] product(s): $(($productsInScope.name) -join ', ')"
    }

    Write-StatusMessage -Event Success -Message "Successfully queried actions of Self service products from HelloID (products with action [$powerShellActionName], action check enabled: $checkProductActions). Result count: $($productsInScope.Count)"

    if ($productsInScope.Count -eq 0) {
        Write-SummaryMessage -Event "Warning" -Message "No Self service products in scope have been found. No productassignments have been changed"
        exit
    }

    # Get HelloID productassignments
    $actionMessage = "querying productassignments from HelloID"

    $getHelloIDProductassignmentsSplatParams = @{
        Uri       = "$($helloIDPortalBaseUrl)/api/v1/product-assignment"
        Method    = "GET"
        Headers   = $helloIDHeaders
        UsePaging = $true
    }
    $helloIDSelfServiceProductassignments = Invoke-HelloIDRestMethod @getHelloIDProductassignmentsSplatParams

    # Filter for productassignments of the products in scope and create indexed hashtable for fast lookups per product
    $actionMessage = "filtering productassignments of the products in scope"

    $productIdsInScope = @{}
    foreach ($productInScope in $productsInScope) {
        $productIdsInScope[$productInScope.productId] = $true
    }

    $helloIDSelfServiceProductassignmentsInScopeGrouped = @{}
    $helloIDSelfServiceProductassignmentsInScopeCount = 0
    foreach ($helloIDSelfServiceProductassignment in $helloIDSelfServiceProductassignments) {
        if (-not [string]::IsNullOrEmpty($helloIDSelfServiceProductassignment.returnDate)) {
            continue
        }

        $productAssignmentProductId = "$($helloIDSelfServiceProductassignment.productGuid)"
        if (-not $productIdsInScope.ContainsKey($productAssignmentProductId)) {
            continue
        }

        if (-not $helloIDSelfServiceProductassignmentsInScopeGrouped.ContainsKey($productAssignmentProductId)) {
            $helloIDSelfServiceProductassignmentsInScopeGrouped[$productAssignmentProductId] = [System.Collections.Generic.List[object]]::New()
        }
        [void]$helloIDSelfServiceProductassignmentsInScopeGrouped[$productAssignmentProductId].Add($helloIDSelfServiceProductassignment)
        $helloIDSelfServiceProductassignmentsInScopeCount++
    }

    Write-StatusMessage -Event Success -Message "Successfully queried productassignments from HelloID (after filtering for active productassignments of the products in scope). Result count: $helloIDSelfServiceProductassignmentsInScopeCount"
    #endregion Get HelloID data

    #region Get Exchange Online data
    Write-StatusMessage -Event Information -Message "------[Exchange Online]-----------"

    $actionMessage = "importing module [ExchangeOnlineManagement]"
    $importModuleSplatParams = @{
        Name        = "ExchangeOnlineManagement"
        Cmdlet      = $exchangeOnlineCommands
        Verbose     = $false
        ErrorAction = "Stop"
    }
    $null = Import-Module @importModuleSplatParams

    $actionMessage = "retrieving certificate"
    $certificate = Get-MSEntraCertificate

    # Docs: https://learn.microsoft.com/en-us/powershell/module/exchange/connect-exchangeonline
    $actionMessage = "connecting to Microsoft Exchange Online"
    $createExchangeSessionSplatParams = @{
        Organization          = $EntraIdOrganization
        AppID                 = $EntraIdAppId
        Certificate           = $certificate
        CommandName           = $exchangeOnlineCommands
        ShowBanner            = $false
        ShowProgress          = $false
        TrackPerformance      = $false
        SkipLoadingCmdletHelp = $true
        SkipLoadingFormatData = $true
        ErrorAction           = "Stop"
    }
    $null = Connect-ExchangeOnline @createExchangeSessionSplatParams

    Write-StatusMessage -Event Success -Message "Successfully connected to Microsoft Exchange Online"

    # Get Exchange Online shared mailboxes
    # Docs: https://learn.microsoft.com/en-us/powershell/module/exchange/get-exomailbox
    $actionMessage = "querying Exchange Online shared mailboxes that match filter [$exchangeMailboxesFilter]"

    $exoMailboxProperties = @("Guid", "Id", "Identity", "UserPrincipalName", "Name", "DisplayName", "RecipientType", "RecipientTypeDetails")
    $getEXOMailboxSplatParams = @{
        Properties           = $exoMailboxProperties
        RecipientTypeDetails = "SharedMailbox"
        ResultSize           = "Unlimited"
        Verbose              = $false
        ErrorAction          = "Stop"
    }
    if (-not [string]::IsNullOrEmpty($exchangeMailboxesFilter)) {
        $getEXOMailboxSplatParams["Filter"] = $exchangeMailboxesFilter
    }
    $exoMailboxes = @(Get-EXOMailbox @getEXOMailboxSplatParams | Select-Object $exoMailboxProperties)

    if ($exoMailboxes.Count -eq 0) {
        throw "No Shared Mailboxes have been found"
    }

    $exoMailboxesGroupedOnGuid = @{} # Hashtable keys are case-insensitive
    foreach ($exoMailbox in $exoMailboxes) {
        $exoMailboxesGroupedOnGuid["$($exoMailbox.Guid)"] = $exoMailbox
    }

    Write-StatusMessage -Event Success -Message "Successfully queried Exchange Online shared mailboxes. Result count: $($exoMailboxes.Count)"

    # Resolve the shared mailbox of each product (via the Guid in the product SKU)
    # NOTE: This is done before querying the permissions, so only the permissions of the mailboxes that are needed are queried
    $actionMessage = "resolving shared mailboxes of the products"

    $productExoMailboxes = @{}
    $productsSkipped = [System.Collections.Generic.List[object]]::New()
    foreach ($productInScope in $productsInScope) {
        $exoMailboxGuid = [Guid]::Empty
        if (-not [Guid]::TryParse($productInScope.code.Substring("$productSkuPrefix".Length), [ref]$exoMailboxGuid)) {
            Write-StatusMessage -Event Error -Message "Skipped Product [$($productInScope.name)]: No valid shared mailbox Guid found in SKU [$($productInScope.code)]"
            [void]$productsSkipped.Add($productInScope)
            continue
        }

        if (-not $exoMailboxesGroupedOnGuid.ContainsKey("$($exoMailboxGuid)")) {
            Write-StatusMessage -Event Error -Message "Skipped Product [$($productInScope.name)]: No Exchange Online shared mailbox found with Guid [$($exoMailboxGuid)]. No productassignments are changed for this product"
            [void]$productsSkipped.Add($productInScope)
            continue
        }

        $productExoMailboxes[$productInScope.productId] = $exoMailboxesGroupedOnGuid["$($exoMailboxGuid)"]
    }

    # Get Exchange Online users (one query), so the users with Full Access can be resolved in memory
    # Exchange Online users are needed so all the attributes are available
    $actionMessage = "querying Exchange Online users"

    $exoUsers = @(Get-User -ResultSize Unlimited -Verbose:$false -ErrorAction Stop)

    if ($exoUsers.Count -eq 0) {
        throw "No Users have been found"
    }

    $exoUsersGroupedOnUserPrincipalName = @{} # Hashtable keys are case-insensitive
    foreach ($exoUser in $exoUsers) {
        if (-not [string]::IsNullOrEmpty("$($exoUser.UserPrincipalName)")) {
            $exoUsersGroupedOnUserPrincipalName["$($exoUser.UserPrincipalName)"] = $exoUser
        }
    }

    Write-StatusMessage -Event Success -Message "Successfully queried Exchange Online users. Result count: $($exoUsers.Count)"

    # Get the users with Full Access of the shared mailboxes that are needed, each mailbox only once
    # NOTE: Get-EXOMailboxPermission only supports a query per mailbox, so there is no bulk alternative
    # Docs: https://learn.microsoft.com/en-us/powershell/module/exchange/get-exomailboxpermission
    $exoMailboxCorrelationValuesGroupedOnGuid = @{}
    $exoMailboxesFailedGroupedOnGuid = @{}
    foreach ($exoMailbox in ($productExoMailboxes.Values | Sort-Object -Property Guid -Unique)) {
        $actionMessage = "querying Full Access permissions of Exchange Online shared mailbox [$($exoMailbox.UserPrincipalName)]"

        try {
            $fullAccessPermissions = @(Get-EXOMailboxPermission -Identity $exoMailbox.UserPrincipalName -ResultSize Unlimited -Verbose:$false -ErrorAction Stop) # Returns UPN of users, DisplayName of groups

            # Filter out "NT AUTHORITY\*" and "Domain Admins" Group
            $fullAccessPermissions = @($fullAccessPermissions | Where-Object { ($_.accessRights -like "*fullaccess*") -and -not($_.Deny -eq $true) -and -not($_.User -like "NT AUTHORITY\*") -and -not($_.User -like "*\Domain Admins") })

            $correlationValues = @{} # Hashtable keys are case-insensitive
            foreach ($fullAccessPermission in $fullAccessPermissions) {
                if ($null -eq $fullAccessPermission.User) {
                    continue
                }

                $exoUser = $exoUsersGroupedOnUserPrincipalName["$($fullAccessPermission.User)"]
                if ($null -eq $exoUser) {
                    Write-Verbose "No Exchange Online user found for [$($fullAccessPermission.User)] with Full Access to [$($exoMailbox.UserPrincipalName)]"
                    continue
                }

                $exoUserCorrelationValue = "$($exoUser.$exoUserCorrelationProperty)"
                if (-not [string]::IsNullOrEmpty($exoUserCorrelationValue)) {
                    $correlationValues[$exoUserCorrelationValue] = $true
                }
            }

            $exoMailboxCorrelationValuesGroupedOnGuid["$($exoMailbox.Guid)"] = @($correlationValues.Keys)

            Write-Verbose "Successfully queried Full Access permissions of Exchange Online shared mailbox [$($exoMailbox.UserPrincipalName)]. Result count: $($fullAccessPermissions.Count)"
        }
        catch {
            # The permissions are unknown, so the products of this mailbox are skipped to make sure nothing is revoked by mistake
            $exoMailboxesFailedGroupedOnGuid["$($exoMailbox.Guid)"] = $true
            $errorMessages = Resolve-ErrorMessage -ErrorObject $PSItem -ActionMessage $actionMessage
            Write-Verbose $errorMessages.WarningMessage
            Write-StatusMessage -Event Error -Message $errorMessages.ErrorMessage
        }
    }

    foreach ($productInScope in $productsInScope) {
        if ($productExoMailboxes.ContainsKey($productInScope.productId) -and $exoMailboxesFailedGroupedOnGuid.ContainsKey("$($productExoMailboxes[$productInScope.productId].Guid)")) {
            Write-StatusMessage -Event Error -Message "Skipped Product [$($productInScope.name)]: Full Access permissions of the Exchange Online shared mailbox could not be queried. No productassignments are changed for this product"
            $productExoMailboxes.Remove($productInScope.productId)
            [void]$productsSkipped.Add($productInScope)
        }
    }

    Write-StatusMessage -Event Success -Message "Successfully queried Full Access permissions of [$($exoMailboxCorrelationValuesGroupedOnGuid.Keys.Count)] Exchange Online shared mailboxes"
    #endregion Get Exchange Online data

    #region Calculate productassignments
    Write-StatusMessage -Event Information -Message "------[Calculations of combined data]------"

    $newProductAssignmentObjects = [System.Collections.Generic.List[object]]::New()
    $obsoleteProductAssignmentObjects = [System.Collections.Generic.List[object]]::New()
    $existingProductAssignmentCount = 0
    $exoUsersWithoutHelloIDUserCount = 0
    $productsCalculatedCount = 0
    foreach ($productInScope in $productsInScope) {
        $actionMessage = "calculating productassignments of Product [$($productInScope.name)]"

        # Products without a resolved shared mailbox are skipped (reason is logged above), so no productassignments are revoked by mistake
        if (-not $productExoMailboxes.ContainsKey($productInScope.productId)) {
            continue
        }

        # Get HelloID users that have Full Access to the shared mailbox of the product
        $productUsersInScope = @{}
        foreach ($exoUserCorrelationValue in $exoMailboxCorrelationValuesGroupedOnGuid["$($productExoMailboxes[$productInScope.productId].Guid)"]) {
            $helloIDUser = $helloIDUsersGrouped[$exoUserCorrelationValue]
            if ($null -eq $helloIDUser) {
                $exoUsersWithoutHelloIDUserCount++
                Write-Verbose "No HelloID user found with $helloIDUserCorrelationProperty [$exoUserCorrelationValue] for Product [$($productInScope.name)]"
                continue
            }

            $productUsersInScope["$($helloIDUser.userGuid)"] = $helloIDUser
        }

        # Get current productassignments
        $currentProductassignments = @{}
        foreach ($currentProductassignment in $helloIDSelfServiceProductassignmentsInScopeGrouped[$productInScope.productId]) {
            $currentProductassignments["$($currentProductassignment.userGuid)"] = $currentProductassignment
        }

        # Define productassignments to grant
        foreach ($userGuid in $productUsersInScope.Keys) {
            if (-not $currentProductassignments.ContainsKey($userGuid)) {
                [void]$newProductAssignmentObjects.Add([PSCustomObject]@{
                        productGuid            = "$($productInScope.productId)"
                        productName            = "$($productInScope.name)"
                        userGuid               = "$($userGuid)"
                        userName               = "$($productUsersInScope[$userGuid].userName)"
                        source                 = "SyncEXOFullAccessPermissionsToProductAssignments"
                        executeApprovalActions = $false
                    })
            }
            else {
                $existingProductAssignmentCount++
            }
        }

        # Define productassignments to revoke
        foreach ($userGuid in $currentProductassignments.Keys) {
            if (-not $productUsersInScope.ContainsKey($userGuid)) {
                [void]$obsoleteProductAssignmentObjects.Add([PSCustomObject]@{
                        productGuid            = "$($productInScope.productId)"
                        productName            = "$($productInScope.name)"
                        userGuid               = "$($userGuid)"
                        userName               = "$($currentProductassignments[$userGuid].userName)"
                        source                 = "SyncEXOFullAccessPermissionsToProductAssignments"
                        executeApprovalActions = $false
                    })
            }
        }

        $productsCalculatedCount++
    }

    Write-StatusMessage -Event Success -Message "Successfully calculated productassignments of [$productsCalculatedCount] Self service products"
    #endregion Calculate productassignments

    #region Log plan and check safety thresholds
    Write-StatusMessage -Event Information -Message "------[Summary]------"

    Write-StatusMessage -Event Information -Message "Total HelloID Self service Product(s) in scope [$($productsInScope.Count)], skipped [$($productsSkipped.Count)]"
    Write-StatusMessage -Event Information -Message "Total HelloID Self service Productassignment(s) already exist (and won't be changed) [$existingProductAssignmentCount]"
    Write-StatusMessage -Event Information -Message "Total HelloID Self service Productassignment(s) to grant [$($newProductAssignmentObjects.Count)]"
    Write-StatusMessage -Event Information -Message "Total HelloID Self service Productassignment(s) to revoke [$($obsoleteProductAssignmentObjects.Count)]"

    if ($exoUsersWithoutHelloIDUserCount -ge 1) {
        Write-StatusMessage -Event Information -Message "Total EXO user(s) with Full Access without a HelloID user [$exoUsersWithoutHelloIDUserCount] (enable verbose logging for details)"
    }

    $actionMessage = "checking safety thresholds"

    foreach ($threshold in @(
            @{ Name = "grant"; Count = $newProductAssignmentObjects.Count; Limit = $grantThreshold }
            @{ Name = "revoke"; Count = $obsoleteProductAssignmentObjects.Count; Limit = $revokeThreshold }
        )) {
        if ($null -ne $threshold.Limit -and $threshold.Count -ge $threshold.Limit) {
            $thresholdMessage = "Number of productassignments to $($threshold.Name) [$($threshold.Count)] is at or above the threshold [$($threshold.Limit)]"
            if ($dryRun -eq $true) {
                Write-StatusMessage -Event Warning -Message "DryRun: The run would be blocked. $thresholdMessage"
            }
            else {
                Write-StatusMessage -Event Error -Message "$thresholdMessage. No changes have been made"
                Write-SummaryMessage -Event "Failed" -Message "Blocked: $thresholdMessage. No changes have been made"
                exit
            }
        }
    }
    #endregion Log plan and check safety thresholds

    #region Process productassignments
    Write-StatusMessage -Event Information -Message "------[Processing]------------------"

    # Grant productassignments
    $productAssignmentGrantsSuccess = 0
    $productAssignmentGrantsError = 0
    foreach ($newProductAssignmentObject in $newProductAssignmentObjects) {
        $actionMessage = "granting productassignment for HelloID user [$($newProductAssignmentObject.userName)] to HelloID Self service Product [$($newProductAssignmentObject.productName)]"

        try {
            $grantBody = @{
                userGuid               = $newProductAssignmentObject.userGuid
                source                 = $newProductAssignmentObject.source
                executeApprovalActions = $newProductAssignmentObject.executeApprovalActions
                comment                = "Synchronized assignment from EXO Full Access Permission"
            } | ConvertTo-Json

            $grantProductassignmentSplatParams = @{
                Uri     = "$($helloIDPortalBaseUrl)/api/v1/product-assignment/$($newProductAssignmentObject.productGuid)"
                Method  = "POST"
                Headers = $helloIDHeaders
                Body    = $grantBody
            }

            if ($dryRun -eq $false) {
                if ($testRun -eq $true) {
                    Write-StatusMessage -Event Information -Message "Test run: $actionMessage"
                }

                $null = Invoke-HelloIDRestMethod @grantProductassignmentSplatParams
                $productAssignmentGrantsSuccess++

                Write-Verbose "Successfully granted productassignment for HelloID user [$($newProductAssignmentObject.userName)] to HelloID Self service Product [$($newProductAssignmentObject.productName)]"
            }
            else {
                if ($testRun -eq $true) {
                    Write-StatusMessage -Event Information -Message "Test run: DryRun: Would grant productassignment for HelloID user [$($newProductAssignmentObject.userName)] to HelloID Self service Product [$($newProductAssignmentObject.productName)]"
                }

                Write-Verbose "DryRun: Would grant productassignment for HelloID user [$($newProductAssignmentObject.userName)] to HelloID Self service Product [$($newProductAssignmentObject.productName)]"
            }
        }
        catch {
            $productAssignmentGrantsError++
            $errorMessages = Resolve-ErrorMessage -ErrorObject $PSItem -ActionMessage $actionMessage
            Write-Verbose $errorMessages.WarningMessage
            Write-StatusMessage -Event Error -Message $errorMessages.ErrorMessage
        }
    }

    # Revoke productassignments
    $productAssignmentRevokesSuccess = 0
    $productAssignmentRevokesError = 0
    foreach ($obsoleteProductAssignmentObject in $obsoleteProductAssignmentObjects) {
        $actionMessage = "revoking productassignment for HelloID user [$($obsoleteProductAssignmentObject.userName)] from HelloID Self service Product [$($obsoleteProductAssignmentObject.productName)]"

        try {
            $revokeBody = @{
                productGuid            = $obsoleteProductAssignmentObject.productGuid
                userGuid               = $obsoleteProductAssignmentObject.userGuid
                executeApprovalActions = $obsoleteProductAssignmentObject.executeApprovalActions
            } | ConvertTo-Json

            $revokeProductassignmentSplatParams = @{
                Uri     = "$($helloIDPortalBaseUrl)/api/v1/product-assignment/unassign/by-product"
                Method  = "POST"
                Headers = $helloIDHeaders
                Body    = $revokeBody
            }

            if ($dryRun -eq $false) {
                if ($testRun -eq $true) {
                    Write-StatusMessage -Event Information -Message "Test run: $actionMessage"
                }

                $null = Invoke-HelloIDRestMethod @revokeProductassignmentSplatParams
                $productAssignmentRevokesSuccess++

                Write-Verbose "Successfully revoked productassignment for HelloID user [$($obsoleteProductAssignmentObject.userName)] from HelloID Self service Product [$($obsoleteProductAssignmentObject.productName)]"
            }
            else {
                if ($testRun -eq $true) {
                    Write-StatusMessage -Event Information -Message "Test run: DryRun: Would revoke productassignment for HelloID user [$($obsoleteProductAssignmentObject.userName)] from HelloID Self service Product [$($obsoleteProductAssignmentObject.productName)]"
                }

                Write-Verbose "DryRun: Would revoke productassignment for HelloID user [$($obsoleteProductAssignmentObject.userName)] from HelloID Self service Product [$($obsoleteProductAssignmentObject.productName)]"
            }
        }
        catch {
            $productAssignmentRevokesError++
            $errorMessages = Resolve-ErrorMessage -ErrorObject $PSItem -ActionMessage $actionMessage
            Write-Verbose $errorMessages.WarningMessage
            Write-StatusMessage -Event Error -Message $errorMessages.ErrorMessage
        }
    }
    #endregion Process productassignments

    #region Log result
    $actionMessage = "logging the result"

    $totalProductAssignments = $existingProductAssignmentCount + $newProductAssignmentObjects.Count
    if ($dryRun -eq $true) {
        $resultMessage = "DryRun: Would synchronize Exchange Online shared mailbox Full Access permissions to [$totalProductAssignments] HelloID Self service Productassignments for [$productsCalculatedCount] HelloID Self service Products. Would grant [$($newProductAssignmentObjects.Count)] and revoke [$($obsoleteProductAssignmentObjects.Count)] productassignments. Skipped [$($productsSkipped.Count)] products"
        Write-StatusMessage -Event Warning -Message $resultMessage
        Write-SummaryMessage -Event "Warning" -Message $resultMessage
    }
    else {
        $resultMessage = "Synchronized Exchange Online shared mailbox Full Access permissions to HelloID Self service Productassignments for [$productsCalculatedCount] HelloID Self service Products. Granted: success [$productAssignmentGrantsSuccess], error [$productAssignmentGrantsError]. Revoked: success [$productAssignmentRevokesSuccess], error [$productAssignmentRevokesError]. Already existing: [$existingProductAssignmentCount]. Skipped [$($productsSkipped.Count)] products"
        if ($productAssignmentGrantsError -ge 1 -or $productAssignmentRevokesError -ge 1) {
            Write-StatusMessage -Event Error -Message $resultMessage
            Write-SummaryMessage -Event "Failed" -Message $resultMessage
        }
        elseif ($productsSkipped.Count -ge 1) {
            Write-StatusMessage -Event Warning -Message $resultMessage
            Write-SummaryMessage -Event "Warning" -Message $resultMessage
        }
        else {
            Write-StatusMessage -Event Success -Message $resultMessage
            Write-SummaryMessage -Event "Success" -Message $resultMessage
        }
    }
    #endregion Log result
}
catch {
    $errorMessages = Resolve-ErrorMessage -ErrorObject $PSItem -ActionMessage $actionMessage

    Write-StatusMessage -Event "Error" -Message $errorMessages.WarningMessage
    Write-SummaryMessage -Event "Failed" -Message $errorMessages.ErrorMessage
    exit
}
#endregion script
