package org.kysecurity.vault.forms;

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

/** A small browser: shows one page and says that it is at the address it was given. */
public class PageForm extends Activity {
    private static final String PAGE = "<!doctype html><title>Nobody is signed in</title>"
        + "<meta name=viewport content='width=device-width'><style>input,button{display:block;font-size:20px;margin:16px 0}</style>"
        + "<form onsubmit=\"document.title=p.value=='web-Secret-1'?'Signed in as '+u.value:'Wrong password';return false\">"
        + "<input id=u name=email type=email autocomplete=username placeholder=Name>"
        + "<input id=p name=password type=password autocomplete=current-password placeholder=Password>"
        + "<button>Sign in</button></form>";

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(48, 240, 48, 48);
        TextView title = new TextView(this);
        WebView web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.setWebChromeClient(new WebChromeClient() {
            @Override public void onReceivedTitle(WebView view, String text) {
                title.setText(text);
            }
        });
        page.addView(title);
        page.addView(web, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.MATCH_PARENT));
        setContentView(page);
        String address = getIntent().getStringExtra("address");
        // Every address answers with the page, so that the web view is really at it, as a browser would be.
        web.setWebViewClient(new WebViewClient() {
            @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                return new WebResourceResponse("text/html", "utf-8", new ByteArrayInputStream(PAGE.getBytes(StandardCharsets.UTF_8)));
            }
        });
        web.loadUrl(address);
    }
}
