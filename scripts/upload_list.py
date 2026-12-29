"""Adds `pio run -t uploadlist`, which writes blocklist.bin to the board."""

from pathlib import Path

Import("env")  # noqa: F821 - provided by PlatformIO

# Same offset as the "blocklist" row in partitions.csv.
OFFSET = "0x170000"


def upload_list(source, target, env):
    if not (Path(env.subst("$PROJECT_DIR")) / "blocklist.bin").exists():
        print("blocklist.bin is missing: run python tools/build_blocklist.py first")
        return 1
    env.AutodetectUploadPort()
    return env.Execute(
        '"$PYTHONEXE" "$UPLOADER" --chip esp32 --port "$UPLOAD_PORT" '
        f'--baud $UPLOAD_SPEED write_flash {OFFSET} "$PROJECT_DIR/blocklist.bin"'
    )


env.AddCustomTarget(  # noqa: F821
    name="uploadlist",
    dependencies=None,
    actions=upload_list,
    title="Upload blocklist",
    description="Write blocklist.bin to the board",
)
