import com.microsoft.bingads.ServiceClient;
import javax.xml.ws.BindingProvider;
import javax.xml.ws.Response;

public class AdsClient {
    public void configure(ServiceClient<?> serviceClient, Response<?> asyncResp) {
        BindingProvider bp = (BindingProvider) serviceClient.getService();
        Object ctx = asyncResp.getContext();
    }
}
