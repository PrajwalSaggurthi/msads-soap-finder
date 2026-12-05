<?php

use Microsoft\BingAds\Auth\ApiEnvironment;
use Microsoft\BingAds\Auth\ServiceClient;
use Microsoft\BingAds\Auth\ServiceClientType;

try {
    $client = new ServiceClient(
        ServiceClientType::CampaignManagementVersion13,
        $authorizationData,
        ApiEnvironment::Production
    );
    $ad = new SoapVar($expandedTextAd, SOAP_ENC_OBJECT, 'ExpandedTextAd', $namespace);
    $client->GetService()->AddAds($request);
} catch (SoapFault $e) {
    echo $e->getMessage();
}
