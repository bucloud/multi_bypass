from pathlib import Path


def patch():
    bg = Path("flutter_app/android/app/build.gradle")
    if bg.exists():
        txt = bg.read_text(encoding="utf-8")
        sc = (
            "    def keystoreProperties = new Properties()\n"
            '    def keystorePropertiesFile = rootProject.file("key.properties")\n'
            "    if (keystorePropertiesFile.exists()) {\n"
            "        keystoreProperties.load(new FileInputStream(keystorePropertiesFile))\n"
            "    }\n"
            "    signingConfigs {\n"
            "        release {\n"
            '            keyAlias keystoreProperties["keyAlias"]\n'
            '            keyPassword keystoreProperties["keyPassword"]\n'
            '            storeFile keystoreProperties["storeFile"] ? file(keystoreProperties["storeFile"]) : null\n'
            '            storePassword keystoreProperties["storePassword"]\n'
            "        }\n"
            "    }\n"
            "    buildTypes {"
        )
        if "signingConfigs {" not in txt:
            assert "    buildTypes {" in txt, "buildTypes block not found in build.gradle"
            txt = txt.replace("    buildTypes {", sc, 1)
        txt = txt.replace("signingConfig signingConfigs.debug", "signingConfig signingConfigs.release")
        txt = txt.replace('signingConfig = signingConfigs.getByName("debug")', 'signingConfig = signingConfigs.getByName("release")')
        bg.write_text(txt, encoding="utf-8")

    bgk = Path("flutter_app/android/app/build.gradle.kts")
    if bgk.exists():
        txt = bgk.read_text(encoding="utf-8")
        imports = "import java.util.Properties\nimport java.io.FileInputStream\n"
        sc = (
            "    val keystoreProperties = Properties()\n"
            '    val keystorePropertiesFile = rootProject.file("key.properties")\n'
            "    if (keystorePropertiesFile.exists()) {\n"
            "        keystoreProperties.load(FileInputStream(keystorePropertiesFile))\n"
            "    }\n"
            "    signingConfigs {\n"
            '        create("release") {\n'
            '            keyAlias = keystoreProperties.getProperty("keyAlias")\n'
            '            keyPassword = keystoreProperties.getProperty("keyPassword")\n'
            '            storeFile = keystoreProperties.getProperty("storeFile")?.let { file(it) }\n'
            '            storePassword = keystoreProperties.getProperty("storePassword")\n'
            "        }\n"
            "    }\n"
            "    buildTypes {"
        )
        if "signingConfigs {" not in txt:
            assert "    buildTypes {" in txt, "buildTypes block not found in build.gradle.kts"
            txt = imports + txt.replace("    buildTypes {", sc, 1)
        txt = txt.replace('signingConfig = signingConfigs.getByName("debug")', 'signingConfig = signingConfigs.getByName("release")')
        bgk.write_text(txt, encoding="utf-8")


if __name__ == "__main__":
    patch()
