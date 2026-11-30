// The Android Gradle plugin, lint and Robolectric pull old copies of these
// onto build and test classpaths (none ship in the APK); GitHub flags them.
// Pinned here so the dependency graph stops reporting them until the tools
// catch up. Bouncy Castle modules must stay on one version together.
val buildToolPins = mapOf(
    "org.bouncycastle:bcprov-jdk18on" to "1.87",
    "org.bouncycastle:bcpkix-jdk18on" to "1.87",
    "org.bouncycastle:bcutil-jdk18on" to "1.87",
    "org.jdom:jdom2" to "2.0.6.1",
    "org.bitbucket.b_c:jose4j" to "0.9.7",
    "org.apache.httpcomponents:httpclient" to "4.5.14",
    "org.apache.commons:commons-lang3" to "3.22.0",
)

buildscript {
    dependencies {
        constraints {
            classpath("com.google.guava:guava:33.8.0-jre") {
                because("Dependabot high alert on the AGP build classpath")
            }
            // buildscript can't see top-level vals, so these repeat buildToolPins.
            classpath("org.bouncycastle:bcprov-jdk18on:1.87") { because("Dependabot alerts, AGP build classpath") }
            classpath("org.bouncycastle:bcpkix-jdk18on:1.87") { because("Dependabot alerts, AGP build classpath") }
            classpath("org.bouncycastle:bcutil-jdk18on:1.87") { because("Dependabot alerts, AGP build classpath") }
            classpath("org.jdom:jdom2:2.0.6.1") { because("Dependabot alerts, AGP build classpath") }
            classpath("org.bitbucket.b_c:jose4j:0.9.7") { because("Dependabot alerts, AGP build classpath") }
            classpath("org.apache.httpcomponents:httpclient:4.5.14") { because("Dependabot alerts, AGP build classpath") }
            classpath("org.apache.commons:commons-lang3:3.22.0") { because("Dependabot alerts, AGP build classpath") }
        }
    }
}

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.compose) apply false
}

// Lint (com.android.tools.lint) and Robolectric still request older Guava on
// their own configurations; lift every request so the dependency graph
// carries a single patched version.
subprojects {
    configurations.configureEach {
        resolutionStrategy.eachDependency {
            if (requested.group == "com.google.guava" && requested.name == "guava") {
                useVersion("33.7.2-jre")
                because("Dependabot high alert; build/test classpath only")
            }
            val pin = buildToolPins["${requested.group}:${requested.name}"]
            if (pin != null && requested.version != pin) {
                useVersion(pin)
                because("Dependabot alert; build/test classpath only")
            }
        }
    }
}
