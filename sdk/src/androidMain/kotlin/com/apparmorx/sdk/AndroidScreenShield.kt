package com.apparmorx.sdk

import android.app.Activity
import android.app.Application
import android.content.Context
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import java.lang.ref.WeakReference
import kotlin.concurrent.Volatile

/**
 * Reusable Android screen-capture (`FLAG_SECURE`) and overlay tapjacking
 * (`filterTouchesWhenObscured`) shield shared across the native Android SDK, Flutter plugin,
 * and React Native module.
 */
public class AndroidScreenShield(
    context: Context,
    initialSecureScreen: Boolean = false,
    initialFilterTouches: Boolean = false,
    initialActivity: Activity? = null,
) {
    private val application: Application? = (context.applicationContext ?: context) as? Application
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    public var secureScreen: Boolean = initialSecureScreen
        private set

    @Volatile
    public var filterTouches: Boolean = initialFilterTouches
        private set

    @Volatile
    private var currentActivity: WeakReference<Activity>? = initialActivity?.let { WeakReference(it) }

    @Volatile
    private var released: Boolean = false

    private val lifecycleCallbacks = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
            attachAndApply(activity)
        }

        override fun onActivityStarted(activity: Activity) {
            attachAndApply(activity)
        }

        override fun onActivityResumed(activity: Activity) {
            attachAndApply(activity)
        }

        override fun onActivityPaused(activity: Activity) {}
        override fun onActivityStopped(activity: Activity) {}
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
        override fun onActivityDestroyed(activity: Activity) {
            if (currentActivity?.get() === activity) {
                currentActivity = null
            }
        }
    }

    init {
        application?.registerActivityLifecycleCallbacks(lifecycleCallbacks)
        initialActivity?.let { applyToActivity(it, secureScreen, filterTouches) }
    }

    public fun attachActivity(activity: Activity) {
        if (released) return
        attachAndApply(activity)
    }

    public fun update(
        secureScreen: Boolean = this.secureScreen,
        filterTouches: Boolean = this.filterTouches,
    ) {
        if (released) return
        this.secureScreen = secureScreen
        this.filterTouches = filterTouches
        currentActivity?.get()?.let { applyToActivity(it, secureScreen, filterTouches) }
    }

    public fun release() {
        if (released) return
        released = true
        application?.unregisterActivityLifecycleCallbacks(lifecycleCallbacks)
        currentActivity = null
    }

    private fun attachAndApply(activity: Activity) {
        currentActivity = WeakReference(activity)
        applyToActivity(activity, secureScreen, filterTouches)
    }

    public companion object {
        public fun applyToActivity(
            activity: Activity,
            secureScreen: Boolean,
            filterTouches: Boolean,
            handler: Handler = Handler(Looper.getMainLooper()),
        ) {
            val task = Runnable {
                if (activity.isFinishing || activity.isDestroyed) return@Runnable
                val window = activity.window ?: return@Runnable
                if (secureScreen) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
                window.decorView.filterTouchesWhenObscured = filterTouches
            }
            if (Looper.myLooper() == Looper.getMainLooper()) {
                task.run()
            } else {
                handler.post(task)
            }
        }
    }
}
