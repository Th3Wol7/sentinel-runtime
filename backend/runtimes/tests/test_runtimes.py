from sentinel_runtimes import dotnet, golang, java, node

# --- Go: the exact text `go version -m` embeds in a binary ---
GO_BUILDINFO = (
    "go\tgo1.21.5\n"
    "path\texample.com/app\n"
    "mod\texample.com/app\t(devel)\t\n"
    "dep\tgithub.com/pkg/errors\tv0.9.1\th1:abc=\n"
    "dep\tgopkg.in/yaml.v3\tv3.0.1\th1:def=\n"
    "build\t-compiler=gc\n"
)


def test_go_parses_modules_from_text():
    info = golang.parse_modules(GO_BUILDINFO)
    assert info["go"] == "go1.21.5" and info["main"]["module"] == "example.com/app"
    names = {d["module"]: d["version"] for d in info["deps"]}
    assert names == {"github.com/pkg/errors": "v0.9.1", "gopkg.in/yaml.v3": "v3.0.1"}


def test_go_carves_buildinfo_from_binary_bytes():
    blob = b"\x7fELF" + b"\x00" * 200 + b"\xff Go buildinf:" + GO_BUILDINFO.encode() + b"\x00\x01junk"
    comps = golang.components(golang.read_binary(blob))
    assert {c["name"] for c in comps} == {"github.com/pkg/errors", "gopkg.in/yaml.v3"}
    assert all(c["ecosystem"] == "Go" for c in comps)


# --- Java: classpath + mapped jars ---
def test_java_classpath_and_version_extraction():
    argv = ["java", "-cp", "/opt/lib/guava-31.1-jre.jar:/opt/lib/app.jar", "-jar", "/opt/svc-2.3.0.jar", "Main"]
    comps = {c["name"]: c["version"] for c in java.recover(argv, ["/opt/lib/log4j-core-2.14.1.jar"])}
    assert comps["guava"] == "31.1-jre"
    assert comps["svc"] == "2.3.0"
    assert comps["log4j-core"] == "2.14.1"  # from maps
    assert comps["app"] == ""  # no parseable version


# --- .NET: deps.json ---
def test_dotnet_deps_json_lists_packages_not_project():
    deps = {
        "libraries": {
            "MyApp/1.0.0": {"type": "project"},
            "Newtonsoft.Json/13.0.3": {"type": "package"},
            "Serilog/3.1.1": {"type": "package"},
        }
    }
    comps = {c["name"]: c["version"] for c in dotnet.components(deps)}
    assert comps == {"Newtonsoft.Json": "13.0.3", "Serilog": "3.1.1"}  # project excluded


# --- Node: package-lock v2/v3 and v1 ---
def test_node_lockfile_v3():
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "node_modules/lodash": {"version": "4.17.21"},
            "node_modules/express": {"version": "4.18.2"},
            "node_modules/express/node_modules/debug": {"version": "2.6.9"},
        },
    }
    comps = {c["name"]: c["version"] for c in node.parse_package_lock(lock)}
    assert comps == {"lodash": "4.17.21", "express": "4.18.2", "debug": "2.6.9"}


def test_node_lockfile_v1_nested():
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "lodash": {"version": "4.17.21"},
            "express": {"version": "4.18.2", "dependencies": {"debug": {"version": "2.6.9"}}},
        },
    }
    comps = {c["name"]: c["version"] for c in node.parse_package_lock(lock)}
    assert comps == {"lodash": "4.17.21", "express": "4.18.2", "debug": "2.6.9"}
