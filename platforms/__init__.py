from platforms.web        import WebPlatform
from platforms.android    import AndroidPlatform
from platforms.ios        import IosPlatform
from platforms.api        import ApiPlatform
from platforms.network    import NetworkPlatform
from platforms.code       import CodePlatform
from platforms.cloud      import CloudPlatform
from platforms.blockchain import BlockchainPlatform
from platforms.desktop    import DesktopPlatform
from platforms.hardware   import HardwarePlatform

REGISTRY = {
    "web":        WebPlatform,
    "android":    AndroidPlatform,
    "ios":        IosPlatform,
    "api":        ApiPlatform,
    "network":    NetworkPlatform,
    "code":       CodePlatform,
    "cloud":      CloudPlatform,
    "blockchain": BlockchainPlatform,
    "desktop":    DesktopPlatform,
    "hardware":   HardwarePlatform,
}

def get_platform(name: str):
    cls = REGISTRY.get(name)
    if not cls:
        raise ValueError(f"Unknown platform: {name}. Choose from: {list(REGISTRY)}")
    return cls
