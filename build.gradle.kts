plugins {
    id("java-library")
    alias(libs.plugins.shadow)
    alias(libs.plugins.run.velocity)
    alias(libs.plugins.resource.factory.velocity)
}

repositories {
    mavenCentral()
    maven("https://repo.papermc.io/repository/maven-public/")
}

dependencies {
    compileOnly(libs.velocity.api)
}

velocityPluginJson {
    id = "caeruleus"
    name = "Caeruleus"
    main = "org.icarus.caeruleus.Caeruleus"
    authors = listOf("Ph0sphor")
}

java {
    toolchain.languageVersion = JavaLanguageVersion.of(21)
}

tasks {
    build {
        dependsOn(shadowJar)
    }

    runVelocity {
        velocityVersion(libs.versions.velocity.api.get())
    }
}
