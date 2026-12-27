package swurg.observers;

import burp.http.MyHttpRequest;
import java.util.List;

public interface TableModelObserver {
    void onMyHttpRequestsUpdate(int event, List<MyHttpRequest> myHttpRequests);
}
