package org.kysecurity.vault.app

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context

/** Locks the vault or clears a copied value after the person left. Android stops the clocks of an app in the background. */
class LaterJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        val model = (application as VaultApp).model
        when (params.jobId) {
            LOCK -> model.lockIfAway()
            CLEAR_CLIPBOARD -> model.clipboard.clear()
        }
        return false
    }

    override fun onStopJob(params: JobParameters): Boolean = false

    companion object {
        const val LOCK = 1
        const val CLEAR_CLIPBOARD = 2

        fun schedule(context: Context, id: Int, seconds: Int) {
            val job = JobInfo.Builder(id, ComponentName(context, LaterJob::class.java))
                .setMinimumLatency(seconds * 1000L).setOverrideDeadline(seconds * 1000L + 5000).build()
            context.getSystemService(JobScheduler::class.java).schedule(job)
        }

        fun cancel(context: Context, id: Int) = context.getSystemService(JobScheduler::class.java).cancel(id)
    }
}
