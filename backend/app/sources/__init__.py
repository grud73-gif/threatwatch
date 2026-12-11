from .cisa_kev import CisaKev
from .nvd import Nvd
from .ransomware_live import RansomwareLive, RansomwareLiveGroupProfiles, RansomwareLiveGroups
from .rss import Acsc, Media, Ncsc


def build_sources(client=None):
    """All sources, in the order they should first run. Add new adapters here."""
    return [
        RansomwareLiveGroups(client),
        RansomwareLive(client),
        RansomwareLiveGroupProfiles(client),
        CisaKev(client),
        Acsc(client),
        Ncsc(client),
        Media(client),
        Nvd(client),
    ]
