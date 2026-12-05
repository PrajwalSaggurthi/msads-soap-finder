$endpoint = "https://campaign.api.sandbox.bingads.microsoft.com/Api/Advertiser/CampaignManagement/v13/CampaignManagementService.svc?wsdl"
$headers = @{
    "SOAPAction" = "GetCampaignsByAccountId"
    "AuthenticationToken" = $accessToken
}
Invoke-WebRequest -Uri $endpoint -Method Post -Headers $headers -Body $soapBody
