plugins {
    alias(libs.plugins.kotlin.jvm)
}

// Pure JVM module: no Android APIs, so this code can be lifted into the real backend as-is.
java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
    }
}

dependencies {
    // NOTE: verify Bouncy Castle against Chalo's approved software list before production use.
    implementation(libs.bouncycastle.bcprov)
    testImplementation(libs.junit)
    testImplementation(libs.bouncycastle.bcpkix)
}
