package org.kysecurity.vault.forms;

import android.app.Activity;
import android.credentials.CreateCredentialException;
import android.credentials.CreateCredentialRequest;
import android.credentials.CreateCredentialResponse;
import android.credentials.CredentialManager;
import android.credentials.CredentialOption;
import android.credentials.GetCredentialException;
import android.credentials.GetCredentialRequest;
import android.credentials.GetCredentialResponse;
import android.os.Bundle;
import android.os.OutcomeReceiver;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import org.json.JSONObject;

/** The same small browser on a page that uses passkeys. It checks the answers as the site would. */
public class PasskeyForm extends Activity {
    private static final String TYPE = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL";
    private static final String KEYS = "androidx.credentials.BUNDLE_KEY_";
    private static final String CHALLENGE = "bm90LWEtc2VjcmV0LWNoYWxsZW5nZQ";
    private TextView title;
    private String origin;
    private byte[] key;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        origin = getIntent().getStringExtra("address");
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(48, 240, 48, 48);
        title = new TextView(this);
        title.setText("Nobody is signed in");
        page.addView(title);
        button(page, "Make a passkey", this::make);
        button(page, "Use a passkey", this::use);
        setContentView(page);
    }

    private void button(LinearLayout page, String text, Runnable work) {
        Button button = new Button(this);
        button.setAllCaps(false);
        button.setText(text);
        button.setOnClickListener(view -> work.run());
        page.addView(button);
    }

    private static Bundle data(String subtype, String json) {
        Bundle data = new Bundle();
        data.putString(KEYS + "SUBTYPE", "androidx.credentials.BUNDLE_VALUE_SUBTYPE_" + subtype);
        data.putString(KEYS + "REQUEST_JSON", json);
        return data;
    }

    private void make() {
        Bundle data = data("CREATE_PUBLIC_KEY_CREDENTIAL_REQUEST", "{\"rp\":{\"id\":\"form.example.test\",\"name\":\"Web Form\"},"
            + "\"user\":{\"id\":\"cGVyc29u\",\"name\":\"passkey-person\",\"displayName\":\"Passkey Person\"},\"challenge\":\"" + CHALLENGE + "\","
            + "\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7}]}");
        Bundle person = new Bundle();
        person.putCharSequence(KEYS + "USER_ID", "passkey-person");
        data.putBundle(KEYS + "REQUEST_DISPLAY_INFO", person);
        CreateCredentialRequest request = new CreateCredentialRequest.Builder(TYPE, data, data).setOrigin(origin)
            .setAlwaysSendAppInfoToProvider(true).build();
        getSystemService(CredentialManager.class).createCredential(this, request, null, getMainExecutor(),
            new OutcomeReceiver<CreateCredentialResponse, CreateCredentialException>() {
                @Override public void onResult(CreateCredentialResponse answer) {
                    show(() -> {
                        JSONObject response = new JSONObject(answer.getData().getString(KEYS + "REGISTRATION_RESPONSE_JSON")).getJSONObject("response");
                        checkClientData(response, "webauthn.create");
                        key = bytes(response, "publicKey");
                        return "Passkey made";
                    });
                }

                @Override public void onError(CreateCredentialException error) {
                    title.setText("Not made: " + error.getType());
                }
            });
    }

    private void use() {
        Bundle data = data("GET_PUBLIC_KEY_CREDENTIAL_OPTION", "{\"rpId\":\"form.example.test\",\"challenge\":\"" + CHALLENGE + "\"}");
        GetCredentialRequest request = new GetCredentialRequest.Builder(new Bundle()).setOrigin(origin)
            .setAlwaysSendAppInfoToProvider(true).addCredentialOption(new CredentialOption.Builder(TYPE, data, data).build()).build();
        getSystemService(CredentialManager.class).getCredential(this, request, null, getMainExecutor(),
            new OutcomeReceiver<GetCredentialResponse, GetCredentialException>() {
                @Override public void onResult(GetCredentialResponse answer) {
                    show(() -> {
                        JSONObject response = new JSONObject(answer.getCredential().getData().getString(KEYS + "AUTHENTICATION_RESPONSE_JSON"))
                            .getJSONObject("response");
                        checkClientData(response, "webauthn.get");
                        Signature signature = Signature.getInstance("SHA256withECDSA");
                        signature.initVerify(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(key)));
                        signature.update(bytes(response, "authenticatorData"));
                        signature.update(MessageDigest.getInstance("SHA-256").digest(bytes(response, "clientDataJSON")));
                        if (!signature.verify(bytes(response, "signature"))) throw new IllegalStateException("signature");
                        return "Signed in as " + new String(bytes(response, "userHandle"), StandardCharsets.UTF_8);
                    });
                }

                @Override public void onError(GetCredentialException error) {
                    title.setText("Not signed in: " + error.getType());
                }
            });
    }

    private void checkClientData(JSONObject response, String type) throws Exception {
        JSONObject data = new JSONObject(new String(bytes(response, "clientDataJSON"), StandardCharsets.UTF_8));
        if (!type.equals(data.getString("type")) || !CHALLENGE.equals(data.getString("challenge")) || !origin.equals(data.getString("origin"))) {
            throw new IllegalStateException("client data");
        }
    }

    private static byte[] bytes(JSONObject from, String name) throws Exception {
        return Base64.getUrlDecoder().decode(from.getString(name));
    }

    private interface Work { String run() throws Exception; }

    private void show(Work work) {
        try {
            title.setText(work.run());
        } catch (Exception error) {
            title.setText("Refused: " + error);
        }
    }
}
