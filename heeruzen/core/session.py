import os
from utils.logger import logger

try:
    import paramiko
except ImportError:
    paramiko = None

try:
    import winrm
except ImportError:
    winrm = None

try:
    from pymetasploit3.msfrpc import MsfRpcClient
except ImportError:
    MsfRpcClient = None


class SSHSession:
    """
    Thin wrapper around Paramiko for executing commands and transferring files
    on a remote target via SSH.
    """

    def __init__(self, host: str, username: str, password: str = None, key_path: str = None, port: int = 22, timeout: int = 10):
        if paramiko is None:
            raise ImportError("paramiko is required for SSH sessions. Install via pip install paramiko.")
        self.host = host
        self.username = username
        self.password = password
        self.key_path = key_path
        self.port = port
        self.timeout = timeout
        self.client = None
        self.sftp = None
        self.os_type = "unknown"
        self._connect()
        self.os_type = self.detect_os()

    def _connect(self):
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            pkey = None
            if self.key_path:
                pkey = paramiko.RSAKey.from_private_key_file(os.path.expanduser(self.key_path))
            self.client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                pkey=pkey,
                timeout=self.timeout,
                allow_agent=False,
                look_for_keys=False
            )
            self.sftp = self.client.open_sftp()
            logger.success(f"SSH session established to {self.host}:{self.port} as {self.username}.")
        except Exception as e:
            logger.error(f"Failed to establish SSH session to {self.host}:{self.port}: {e}")
            raise

    def close(self):
        if self.sftp:
            self.sftp.close()
        if self.client:
            self.client.close()

    def run(self, command: str, timeout: int = 30):
        """Execute a command on the remote host and return stdout, stderr, exit_code."""
        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            out = stdout.read().decode(errors="ignore")
            err = stderr.read().decode(errors="ignore")
            exit_code = stdout.channel.recv_exit_status()
            return out, err, exit_code
        except Exception as e:
            logger.error(f"SSH command failed '{command}': {e}")
            return "", str(e), -1

    def upload(self, local_path: str, remote_path: str):
        try:
            self.sftp.put(local_path, remote_path)
            return True
        except Exception as e:
            logger.error(f"Failed to upload {local_path} -> {remote_path}: {e}")
            return False

    def download(self, remote_path: str, local_path: str):
        try:
            self.sftp.get(remote_path, local_path)
            return True
        except Exception as e:
            logger.error(f"Failed to download {remote_path} -> {local_path}: {e}")
            return False

    def detect_os(self) -> str:
        """Best-effort OS detection via uname/powershell."""
        out, err, code = self.run("uname -s")
        if code == 0 and "Linux" in out:
            return "linux"
        if code == 0 and "Darwin" in out:
            return "macos"
        # Fallback checks (rare over SSH for Windows)
        out, err, code = self.run("cmd /c ver")
        if code == 0 and ("Windows" in out or "Microsoft" in out):
            return "windows"
        return "unknown"

    def is_root(self) -> bool:
        out, err, code = self.run("id -u")
        if code == 0:
            try:
                return int(out.strip()) == 0
            except ValueError:
                return False
        return False


class WinRMSession:
    """
    WinRM-based session for Windows remote command execution and file transfer (base64).
    """
    def __init__(self, host: str, username: str, password: str, port: int = 5985, use_ssl: bool = False, timeout: int = 30):
        if winrm is None:
            raise ImportError("pywinrm is required for WinRM sessions. Install via pip install pywinrm")
        scheme = "https" if use_ssl else "http"
        self.endpoint = f"{scheme}://{host}:{port}/wsman"
        self.username = username
        self.password = password
        self.session = winrm.Session(self.endpoint, auth=(username, password), server_cert_validation='ignore')
        self.os_type = "windows"
        self.timeout = timeout
        logger.success(f"WinRM session established to {host}:{port} as {username}.")

    def run(self, command: str, timeout: int = None):
        """Run a command via WinRM, returning stdout, stderr, exit code."""
        t = timeout or self.timeout
        try:
            res = self.session.run_cmd(command, timeout=t)
            out = (res.std_out or b"").decode(errors="ignore")
            err = (res.std_err or b"").decode(errors="ignore")
            return out, err, res.status_code
        except Exception as e:
            logger.error(f"WinRM command failed '{command}': {e}")
            return "", str(e), -1

    def run_ps(self, script: str, timeout: int = None):
        t = timeout or self.timeout
        try:
            res = self.session.run_ps(script, timeout=t)
            out = (res.std_out or b"").decode(errors="ignore")
            err = (res.std_err or b"").decode(errors="ignore")
            return out, err, res.status_code
        except Exception as e:
            logger.error(f"WinRM PowerShell failed: {e}")
            return "", str(e), -1

    def upload(self, local_path: str, remote_path: str):
        """Upload by base64-encoding locally and writing on remote."""
        try:
            import base64
            with open(local_path, "rb") as f:
                b64 = base64.b64encode(f.read()).decode()
            ps = f"$b64=\"{b64}\"; [IO.File]::WriteAllBytes('{remote_path}', [Convert]::FromBase64String($b64))"
            _, err, code = self.run_ps(ps)
            return code == 0
        except Exception as e:
            logger.error(f"WinRM upload failed {local_path}->{remote_path}: {e}")
            return False

    def download(self, remote_path: str, local_path: str):
        """Download by base64-encoding remote file and writing locally."""
        try:
            import base64
            ps = f"[Convert]::ToBase64String([IO.File]::ReadAllBytes('{remote_path}'))"
            out, err, code = self.run_ps(ps)
            if code != 0 or not out:
                logger.error(f"WinRM download failed for {remote_path}: {err}")
                return False
            data = base64.b64decode(out.strip())
            with open(local_path, "wb") as f:
                f.write(data)
            return True
        except Exception as e:
            logger.error(f"WinRM download failed {remote_path}->{local_path}: {e}")
            return False

    def is_admin(self) -> bool:
        ps = "whoami /groups | findstr S-1-5-32-544"
        out, err, code = self.run(ps)
        return code == 0 and out.strip() != ""


class MetasploitSession:
    """
    Minimal Metasploit RPC client wrapper for running modules.
    """
    def __init__(self, password: str, username: str = "msf", host: str = "127.0.0.1", port: int = 55552, ssl: bool = False):
        if MsfRpcClient is None:
            raise ImportError("pymetasploit3 is required for Metasploit RPC. Install via pip install pymetasploit3")
        self.client = MsfRpcClient(password, username=username, server=host, port=port, ssl=ssl)
        logger.success(f"Connected to Metasploit RPC at {host}:{port} as {username}")

    def run_module(self, mtype: str, mname: str, options: dict):
        """
        Run a Metasploit module. mtype in {'exploit','auxiliary','post'}.
        Returns result dict from pymetasploit3 execute.
        """
        try:
            mod = getattr(self.client, mtype)[mname]
            res = mod.execute(options)
            return res
        except Exception as e:
            logger.error(f"Metasploit module {mtype}/{mname} failed: {e}")
            return None

    def list_sessions(self):
        try:
            return self.client.sessions.list
        except Exception as e:
            logger.error(f"Failed to list Metasploit sessions: {e}")
            return {}
