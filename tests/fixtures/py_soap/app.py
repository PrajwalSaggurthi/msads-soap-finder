from suds import WebFault
from bingads.v13 import *
from bingads.service_client import ServiceClient


def create_client(auth_data):
    client = ServiceClient(
        service="CampaignManagementService",
        version=13,
        authorization_data=auth_data,
        timeout=60,
    )
    _raw = client.soap_client
    return client


def build_campaign(client):
    campaign = client.factory.create("Campaign")
    set_elements_to_none(campaign)
    campaign.BudgetType = client.factory.create("BudgetLimitType").DailyBudgetStandard
    campaigns = client.factory.create("ArrayOfCampaign")
    campaigns.Campaign.append(campaign)
    tags = client.factory.create("ns3:ArrayOfstring")
    kv = KeyValuePairOfstringstring(Key="env", Value="prod")
    response = client.AddCampaigns(AccountId=1, Campaigns=campaigns)
    ids = response.CampaignIds["long"]
    return ids, tags, kv
