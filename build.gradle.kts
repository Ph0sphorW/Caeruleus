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
    // Velocity 运行时已附带 netty，仅编译期需要
    compileOnly(libs.netty.transport)

    implementation(libs.fastjson2)
    implementation(libs.opencsv)
    implementation(libs.fastutil)

    testImplementation(libs.junit.jupiter)
    testImplementation(libs.velocity.api)
    testImplementation(libs.slf4j.api)
    testImplementation(libs.configurate.yaml)
    testImplementation(libs.fastutil)
    testImplementation(libs.netty.transport)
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
    shadowJar {
        // 沙比 Velocity 给我 fastutil 占坑爆 NoClassDef
        // 为了防止优越的浮木优先加载给我这吞掉只能 relocate 了
        // 我想不明白啊为什么给我 Iterator 拿走了
        relocate("it.unimi.dsi.fastutil", "caeruleus.libs.fastutil")
    }

    build {
        dependsOn(shadowJar)
    }

    runVelocity {
        velocityVersion(libs.versions.velocity.api.get())
    }
}
