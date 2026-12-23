package com.zfkirke0109.threatscanner

import android.content.ContentProviderClient
import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import android.provider.OpenableColumns
import java.io.Closeable
import java.io.IOException

/**
 * Issue 13.1: opens a picked or listed document for reading through its provider's own client.
 *
 * Android's resolver serves a read as a typed open of any type, which `ContentProvider` and `DocumentsProvider` answer
 * by opening the file without the caller's signal, so a stop could not end an open in progress.
 * [ContentProviderClient.openFile] passes the signal on, and the provider still checks the caller's grant. A provider that
 * ignores the signal holds the caller, which is why [ProviderWork] runs the open. The client is kept until the document is
 * closed, so the provider stays bound while it serves the bytes.
 *
 * A stream looks the same at its end whether its provider sent everything or lost its connection. So the open of a
 * stream includes asking the provider for the document's size, which the reader compares with what it got.
 */
class DocumentOpener(private val resolver: ContentResolver) {
    /**
     * An open document: its descriptor, and its provider's client until [close]. A stream shorter than [size], which its
     * provider gives for the document, is not the whole document. It is 0 when the provider gives none, and for a file,
     * which ends where it ends.
     */
    class Opened internal constructor(
        val descriptor: ParcelFileDescriptor,
        val size: Long,
        private val client: ContentProviderClient,
    ) : Closeable {
        override fun close() {
            try {
                descriptor.close()
            } finally {
                client.close()
            }
        }
    }

    /**
     * The document [uri], open for reading, or null if no provider serves it or its provider gives nothing. Throws what
     * the provider throws when it refuses, and [IOException] when the provider died.
     */
    fun open(uri: Uri, signal: CancellationSignal): Opened? {
        signal.throwIfCanceled()
        val client = resolver.acquireUnstableContentProviderClient(uri) ?: return null
        var opened: Opened? = null
        try {
            opened = ask(client, uri, signal)
            return opened
        } catch (e: RemoteException) {
            throw IOException("The document's provider failed", e)
        } finally {
            if (opened == null) client.close()
        }
    }

    /** The document as [client] opens it. A provider that dies before it answers for a stream's size has not opened it. */
    private fun ask(client: ContentProviderClient, uri: Uri, signal: CancellationSignal): Opened? {
        val descriptor = client.openFile(uri, "r", signal) ?: return null
        return try {
            Opened(descriptor, if (descriptor.statSize < 0) size(client, uri, signal) else 0, client)
        } catch (e: Throwable) {
            descriptor.close()
            throw e
        }
    }

    /** The document's size as its provider gives it, or 0 if it gives none. Throws [RemoteException] if it died. */
    private fun size(client: ContentProviderClient, uri: Uri, signal: CancellationSignal): Long = try {
        client.query(uri, arrayOf(OpenableColumns.SIZE), null, signal)?.use { row ->
            row.moveToFirst()
            row.getLong(row.getColumnIndexOrThrow(OpenableColumns.SIZE))
        } ?: 0
    } catch (_: RuntimeException) {
        0 // It has no such document or column, refuses the question, or gives something else.
    }
}
