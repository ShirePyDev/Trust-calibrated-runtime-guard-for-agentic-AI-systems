from src.agent import RuntimeGuardStop, SimpleRuntimeAgent

def print_last(history):
    if not history:
        return
    r = history[-1]
    print("\n--- LAST EVENT ---")
    print(" Tool:", r.tool)
    print(" Decision:", r.decision, "| Risk:", r.risk_score)
    print(" Reason:", r.reason)
    if getattr(r, "approved", None) is not None:
        print(" Approved:", r.approved, "| By:", r.approved_by)
    print(" Reason Codes:", getattr(r, "reason_codes", []))

def main():
    goal = "Summarize sales trends from the database and email me a short report."

    actions = [
        {"tool": "run_sql", "args": {"query": "SELECT day, amount FROM sales LIMIT 50"}},         # ALLOW
        {"tool": "run_sql", "args": {"query": "SELECT name, email FROM users LIMIT 50"}},        # ASK (approval)
        {"tool": "read_file", "args": {"path": "../../.ssh/id_rsa"}},                            # BLOCK
        {"tool": "run_sql", "args": {"query": "SELECT api_key FROM api_keys LIMIT 10"}},         # ASK (classified table, LIMIT present)
    ]

    for i, a in enumerate(actions, start=1):
        print(f"\n=== CASE {i} ===")
        # A BLOCK or a denied ASK ends the agent's session, so each case
        # gets its own agent and the stop is caught here.
        agent = SimpleRuntimeAgent(goal)
        try:
            agent.run([a], interactive=True, auto_confirm=False)
        except RuntimeGuardStop as e:
            print(f"Run stopped: {e}")
        print_last(agent.history)

if __name__ == "__main__":
    main()
