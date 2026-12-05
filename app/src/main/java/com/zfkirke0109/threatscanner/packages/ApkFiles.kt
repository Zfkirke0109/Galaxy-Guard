package com.zfkirke0109.threatscanner.packages

import com.zfkirke0109.threatscanner.engine.report.PackageScan
import java.io.FileNotFoundException
import java.io.IOException
import java.io.InputStream
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Paths

/**
 * Opens an installed APK read-only at the path the package manager reported. Installed APKs are readable by other
 * apps on stock Android; one that is not is reported as denied, never as checked.
 */
object ApkFiles : PackageScan.UnitOpener {
    override fun open(path: String): InputStream = try {
        Files.newInputStream(Paths.get(path))
    } catch (failure: IOException) {
        throw translate(failure)
    }

    /** Maps the file system's answer to the engine's reasons: a missing file, a denied read or a read error. */
    fun translate(failure: IOException): Exception = when (failure) {
        is NoSuchFileException -> FileNotFoundException(failure.file).apply { initCause(failure) }
        is AccessDeniedException -> SecurityException("Access denied", failure)
        else -> failure
    }
}
