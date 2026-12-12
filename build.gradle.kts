plugins {
    kotlin("jvm") version "2.4.21"
    application
}

group = "dev.lumen"
version = "0.2.0-dev"

dependencies {
    implementation("com.google.code.gson:gson:2.15.0")
    testImplementation(kotlin("test-junit"))
}

kotlin {
    jvmToolchain(21)
}

application {
    mainClass.set("dev.lumen.cli.MainKt")
    applicationName = "lumen"
    applicationDefaultJvmArgs = listOf(
        "-Dfile.encoding=UTF-8",
        "-Dsun.stdout.encoding=UTF-8",
        "-Dsun.stderr.encoding=UTF-8"
    )
}

tasks.jar {
    manifest {
        attributes["Implementation-Title"] = "LUMEN"
        attributes["Implementation-Version"] = project.version
    }
}

// The macOS /usr/bin/java stub fails without a registered JDK. When JAVA_HOME is
// unset, let the launcher fall back to a Homebrew OpenJDK 21 before using PATH.
tasks.named<CreateStartScripts>("startScripts") {
    doLast {
        val fallback = """
            if [ -z "${'$'}JAVA_HOME" ] ; then
                for candidate in \
                    /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
                    /usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
                    /opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home \
                    /usr/local/opt/openjdk/libexec/openjdk.jdk/Contents/Home ; do
                    if [ -x "${'$'}candidate/bin/java" ] ; then JAVA_HOME=${'$'}candidate ; break ; fi
                done
                if [ -z "${'$'}JAVA_HOME" ] && [ -x /usr/libexec/java_home ] ; then
                    JAVA_HOME=${'$'}(/usr/libexec/java_home -v 21+ 2>/dev/null || true)
                fi
            fi

        """.trimIndent() + "\n"
        val script = unixScript
        val marker = "# Determine the Java command to use to start the JVM."
        val text = script.readText()
        check(marker in text) { "start script layout changed; update the JAVA_HOME fallback" }
        script.writeText(text.replace(marker, fallback + marker))
    }
}
