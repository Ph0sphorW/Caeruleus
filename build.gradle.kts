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
    compileOnly(libs.lombok)
    annotationProcessor(libs.lombok)
    compileOnly(libs.configurate.yaml)

    implementation(libs.fastjson2)

    testImplementation(libs.junit.jupiter)
    testImplementation(libs.configurate.yaml)
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}

velocityPluginJson {
    id = "caeruleus"
    name = "Caeruleus"
    main = "org.icarus.caeruleus.Caeruleus"
    authors = listOf("Ph0sphor", "Steve0807")
}

java {
    toolchain.languageVersion = JavaLanguageVersion.of(21)
}

tasks.withType<JavaCompile> {
    options.encoding = "UTF-8"
}

tasks {
    build {
        dependsOn(shadowJar)
    }

    runVelocity {
        velocityVersion(libs.versions.velocity.api.get())
    }
}
