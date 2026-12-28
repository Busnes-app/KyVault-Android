package org.kysecurity.vault.forms;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/** In Java because this process has no Kotlin library: that is in the app under test. */
public class AppForm extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(48, 240, 48, 48);
        TextView answer = new TextView(this);
        answer.setText("Nobody is signed in");
        EditText name = new EditText(this);
        name.setHint("Email or user name");
        name.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        EditText password = new EditText(this);
        password.setHint("Password");
        password.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        Button go = new Button(this);
        go.setAllCaps(false);
        go.setText("Sign in");
        go.setOnClickListener(view -> answer.setText(
            password.getText().toString().equals("form-Secret-1") ? "Signed in as " + name.getText() : "Wrong password"));
        page.addView(answer);
        page.addView(name);
        page.addView(password);
        page.addView(go);
        setContentView(page);
    }
}
