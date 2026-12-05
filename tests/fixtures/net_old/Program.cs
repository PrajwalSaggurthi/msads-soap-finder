using System;
using System.ServiceModel;
using Microsoft.BingAds;

namespace AdsSync
{
    public class Program
    {
        public static void Run()
        {
            try
            {
                Console.WriteLine("Running");
            }
            catch (FaultException<AdApiFaultDetail> ex)
            {
                Console.WriteLine(ex.Message);
            }
        }
    }
}
