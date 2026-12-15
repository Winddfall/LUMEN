# Offline Test Patterns

Unit tests under `src/test/kotlin/dev/lumen/` must run offline without a physical Android phone or jailbroken iPad.

## 1. Fake `Adb` Double (Executable Shell Script)

Used in `src/test/kotlin/dev/lumen/remediation/RemediationTest.kt` to simulate stateful `adb shell` read/write behavior:

```kotlin
private fun fakeAdb(body: String): Adb {
    val dir = Files.createTempDirectory("lumen-fake-adb-").toFile()
    val state = File(dir, "state").apply { mkdirs() }
    val script = File(dir, "adb")
    script.writeText("#!/bin/sh\nSTATE='${state.absolutePath}'\ncmd=\"\$4\"\n$body\nexit 2\n")
    script.setExecutable(true)
    return Adb(script.absolutePath)
}
```

## 2. Fake `IosRemote` Double (In-Memory Interface)

Used in `src/test/kotlin/dev/lumen/ios/IosScannerTest.kt` to simulate SSH command outputs:

```kotlin
val remote = object : IosRemote {
    override val targetLabel: String = "root@127.0.0.1:2222"

    override fun exec(script: String, timeoutSec: Long): SshResult = when {
        script.contains("ProductVersion") -> SshResult(
            0,
            "PLUTIL\tready\nVERSION\t18.5\nBUILD\t22F76\nMODEL\tiPad7,11\nARCH\tarm64\nUID\t0\nDATA\treadable\n",
        )
        else -> SshResult(1, "unexpected command")
    }
}
```
