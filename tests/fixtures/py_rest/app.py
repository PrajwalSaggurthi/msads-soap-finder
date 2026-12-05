from bingads.service_client import ServiceClient
from bingads.v13.bulk import BulkServiceManager
from openapi_client.exceptions import ApiException
from openapi_client.models.campaign import Campaign


def run(auth_data):
    client = ServiceClient(
        service="CampaignManagementService",
        version=13,
        authorization_data=auth_data,
    )
    try:
        return client, BulkServiceManager, Campaign
    except ApiException as exc:
        return exc.status
