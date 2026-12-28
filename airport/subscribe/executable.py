import platform

from logger import logger


class UnsupportedPlatformError(RuntimeError, SystemExit):
    pass


def which_bin() -> tuple[str, str]:
    cpu_arch = get_cpu_architecture()
    if cpu_arch not in ["amd", "arm"]:
        message = f"subconverter does not support current cpu architecture: {cpu_arch}"
        logger.error(message)
        raise UnsupportedPlatformError(message)

    operating_system = platform.system()
    if operating_system not in ["Windows", "Linux", "Darwin"]:
        message = f"subconverter does not support current operating system: {operating_system}"
        logger.error(message)
        raise UnsupportedPlatformError(message)

    if operating_system == "Windows" and cpu_arch != "amd":
        message = f"the windows version of subconverter only supports amd64 architecture, current: {cpu_arch}"
        logger.error(message)
        raise UnsupportedPlatformError(message)

    clashname = f"clash-{operating_system.lower()}-{cpu_arch}"
    subconverter = f"subconverter-{operating_system.lower()}-{cpu_arch}"

    if operating_system == "Windows":
        clashname += ".exe"
        subconverter += ".exe"

    return clashname, subconverter


def get_cpu_architecture() -> str:
    machine = platform.machine().lower()
    if "x86_64" in machine or "amd64" in machine:
        return "amd"
    if "x86" in machine or "i386" in machine or "i686" in machine:
        return "x86"
    if "arm" in machine or "aarch64" in machine:
        return "arm"
    return "unknown"
