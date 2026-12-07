plugins {
    kotlin("jvm") version "2.0.21"
}

group = "io.cryptovault"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    implementation("net.java.dev.jna:jna:5.15.0")
    implementation("org.json:json:20240303")
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
    systemProperty(
        "jna.library.path",
        file("../../target/release").absolutePath
    )
}
