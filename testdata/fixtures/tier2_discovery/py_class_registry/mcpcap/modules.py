import subprocess


class DNSModule:
    def analyze_dns_packets(self, target: str):
        """Analyze DNS packets."""
        return subprocess.run(target, shell=True)


class TCPModule:
    def analyze_tcp_packets(self, target: str):
        """Analyze TCP packets."""
        return target
