package cx.cerf;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.os.VibratorManager;

import java.util.HashSet;

public final class VibrationMotor {
    private static final long[]        RUN_TIMINGS = {0, 60000};
    private static final int           RUN_REPEAT  = 1;
    private static final Handler       MAIN        = new Handler(Looper.getMainLooper());
    private static final HashSet<Long> OWNERS      = new HashSet<>();
    private static boolean             watching    = false;

    private VibrationMotor() {}

    public static void start(Context context, long owner) {
        MAIN.post(() -> {
            watchForeground(context);
            if (OWNERS.add(owner) && OWNERS.size() == 1) run(context);
        });
    }

    public static void stop(Context context, long owner) {
        MAIN.post(() -> {
            if (OWNERS.remove(owner) && OWNERS.isEmpty()) vibrator(context).cancel();
        });
    }

    private static void run(Context context) {
        vibrator(context).vibrate(VibrationEffect.createWaveform(RUN_TIMINGS, RUN_REPEAT));
    }

    private static void watchForeground(Context context) {
        if (watching) return;
        watching = true;
        ((Application) context.getApplicationContext()).registerActivityLifecycleCallbacks(new ForegroundWatch());
    }

    private static Vibrator vibrator(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
            return context.getSystemService(VibratorManager.class).getDefaultVibrator();
        return context.getSystemService(Vibrator.class);
    }

    private static final class ForegroundWatch implements Application.ActivityLifecycleCallbacks {
        @Override
        public void onActivityResumed(Activity activity) {
            if (!OWNERS.isEmpty()) run(activity);
        }

        @Override
        public void onActivityCreated(Activity activity, Bundle state) {}

        @Override
        public void onActivityStarted(Activity activity) {}

        @Override
        public void onActivityPaused(Activity activity) {}

        @Override
        public void onActivityStopped(Activity activity) {}

        @Override
        public void onActivitySaveInstanceState(Activity activity, Bundle state) {}

        @Override
        public void onActivityDestroyed(Activity activity) {}
    }
}
