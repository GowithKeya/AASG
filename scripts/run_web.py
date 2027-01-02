import os
import sys
import time
import subprocess
import secrets
import tempfile

def main():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.chdir(base_dir)
    if base_dir not in sys.path:
        sys.path.insert(0, base_dir)

    print("==================================================")
    print("             Agent Firewall Launcher              ")
    print("==================================================")
    print(f"Working Directory: {base_dir}")

    python_exe = sys.executable
    from guard.api import Settings
    env = os.environ.copy()
    auth_names = ("AASG_AGENT_TOKEN", "AASG_AGENT_TOKENS", "AASG_REVIEWER_TOKEN", "AASG_BINDING_KEY")
    demo_db = None
    if not any(env.get(name) for name in auth_names):
        for name in ("AASG_AGENT_TOKEN", "AASG_REVIEWER_TOKEN", "AASG_BINDING_KEY"):
            env[name] = secrets.token_urlsafe(32)
        demo_db = tempfile.TemporaryDirectory(prefix="aasg-demo-")
        env["DB_PATH"] = os.path.join(demo_db.name, "simulation.db")
        print("[AUTH] Ephemeral demo credentials and temporary database created for child processes only.")
    else:
        if Settings.from_env() is None:
            raise SystemExit("Incomplete or invalid gateway credentials; refusing startup.")
    dashboard_env = {k:v for k,v in env.items() if k not in ("AASG_AGENT_TOKEN", "AASG_AGENT_TOKENS", "AASG_BINDING_KEY")}

    print("\n[1/2] Starting Agent Firewall API server on http://127.0.0.1:8000 ...")
    api_proc = subprocess.Popen(
        [python_exe, "-m", "uvicorn", "guard.api:app", "--host", "127.0.0.1", "--port", "8000"], env=env
    )
    time.sleep(2)

    print("[2/2] Starting Agent Firewall Streamlit Dashboard on http://localhost:8501 ...")
    dashboard_proc = subprocess.Popen(
        [python_exe, "-m", "streamlit", "run", "dashboard/app.py", "--server.port", "8501", "--server.address", "127.0.0.1", "--server.headless", "true",
         "--browser.gatherUsageStats", "false"], env=dashboard_env
    )

    print("\n" + "="*50)
    print("  [SUCCESS] Agent Firewall Services are running:")
    print("   - Web Dashboard: http://localhost:8501")
    print("   - API Docs:      http://127.0.0.1:8000/docs")
    print("   - API Endpoints: http://127.0.0.1:8000")
    print("="*50)
    print("Press Ctrl+C to stop both services.\n")

    try:
        api_proc.wait()
        dashboard_proc.wait()
    except KeyboardInterrupt:
        print("\nStopping services...")
        api_proc.terminate()
        dashboard_proc.terminate()
        api_proc.wait()
        dashboard_proc.wait()
        print("Agent Firewall services cleanly stopped.")
    finally:
        if demo_db is not None:
            demo_db.cleanup()

if __name__ == "__main__":
    main()
