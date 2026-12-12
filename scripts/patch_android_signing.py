import re
from pathlib import Path


def patch():
    patched = False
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
        txt = re.sub(
            r'signingConfig\s*=?\s*signingConfigs\.(?:getByName\("debug"\)|debug)',
            "signingConfig signingConfigs.release",
            txt,
        )
        assert "signingConfigs.release" in txt, "Failed to wire signingConfigs.release in build.gradle"
        bg.write_text(txt, encoding="utf-8")
        patched = True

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
        txt = re.sub(
            r'signingConfig\s*=\s*signingConfigs\.(?:getByName\("debug"\)|debug)',
            'signingConfig = signingConfigs.getByName("release")',
            txt,
        )
        assert 'getByName("release")' in txt, "Failed to wire release signingConfig in build.gradle.kts"
        bgk.write_text(txt, encoding="utf-8")
        patched = True

    assert patched, "No build.gradle or build.gradle.kts found to patch"


if __name__ == "__main__":
    patch()
