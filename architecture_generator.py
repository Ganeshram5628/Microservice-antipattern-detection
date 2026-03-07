import requests
import json
import random
import uuid

API_URL = "http://3.111.198.114:5050/api/analyze"

def generate_traffic(num_transactions: int, chaos_level: float, scenario_name: str):
    """
    Dynamic Traffic Simulator.
    chaos_level: 0.0 (Perfect) to 1.0 (Absolute Chaos)
    """
    print(f"\n--- Generating {scenario_name} (Chaos Level: {int(chaos_level * 100)}%) ---")
    traces = []
    
    # Pool of simulated microservices
    services = ["Order-Service", "Payment-Service", "Inventory-Service", "User-Service", "Notification-Service"]
    
    for t in range(num_transactions):
        transaction_id = str(uuid.uuid4())[:8]
        spans = []
        
        # Always start with an entry point
        root_id = f"gw_{transaction_id}"
        spans.append({"spanId": root_id, "service": "API-Gateway", "operationName": "POST /api/entry", "parentId": None})
        
        # 1. Healthy Traffic Generation (Base layer)
        for _ in range(random.randint(2, 4)):
            svc = random.choice(services)
            op_name = f"process_{random.choice(['read', 'write', 'compute'])}_{random.randint(10, 99)}"
            spans.append({"spanId": f"h_{uuid.uuid4().hex[:6]}", "service": svc, "operationName": op_name, "parentId": None})
            
        # 2. PROBABILISTIC INJECTION OF ANTI-PATTERNS
        
        # Inject Chatty Service
        if random.random() < chaos_level:
            chat_root = f"chat_root_{transaction_id}"
            spans.append({"spanId": chat_root, "service": "Frontend-BFF", "operationName": "load_dashboard", "parentId": root_id})
            for i in range(random.randint(11, 15)): # > 10 calls triggers Chatty
                spans.append({"spanId": f"c_{transaction_id}_{i}", "service": "User-Service", "operationName": f"get_field_{i}", "parentId": chat_root})

        # Inject Cyclic Dependency
        if random.random() < (chaos_level * 0.8): 
            c1, c2 = random.sample(services, 2)
            id1 = f"cyc1_{transaction_id}"
            id2 = f"cyc2_{transaction_id}"
            id3 = f"cyc3_{transaction_id}"
            spans.append({"spanId": id1, "service": c1, "operationName": "start_sync", "parentId": root_id})
            spans.append({"spanId": id2, "service": c2, "operationName": "middle_sync", "parentId": id1})
            spans.append({"spanId": id3, "service": c1, "operationName": "loop_back", "parentId": id2})

        # Inject Shared Database
        if random.random() < chaos_level:
            db_name = f"QUERY: Shared_Legacy_DB_{random.randint(1,3)}"
            svc1, svc2 = random.sample(services, 2)
            spans.append({"spanId": f"db1_{transaction_id}", "service": svc1, "operationName": db_name, "parentId": root_id})
            spans.append({"spanId": f"db2_{transaction_id}", "service": svc2, "operationName": db_name, "parentId": root_id})

        # Inject Nanoservice
        if random.random() < chaos_level:
            nano_svc = f"Tiny-Util-Service-{random.randint(1, 100)}"
            spans.append({"spanId": f"nano_{transaction_id}", "service": nano_svc, "operationName": "do_one_thing", "parentId": root_id})

        # Inject Distributed Monolith (Deep Chain)
        if random.random() < (chaos_level * 0.5):
            prev_id = root_id
            for i in range(6): # Depth of 6 triggers Monolith
                curr_id = f"mono_{transaction_id}_{i}"
                spans.append({"spanId": curr_id, "service": f"MonoChain-Svc-{i}", "operationName": "blocking_call", "parentId": prev_id})
                prev_id = curr_id
                
        traces.append({
            "transactionName": f"Dynamic_Transaction_{transaction_id}",
            "spans": spans
        })
        
    return {"traces": traces}

def send_to_backend(data):
    try:
        response = requests.post(API_URL, json=data)
        if response.status_code == 200:
            run_id = response.json()['run_id']
            found = response.json()['summary']['antipatterns_found']
            score_res = requests.get(f"{API_URL.replace('/api/analyze', '')}/api/runs/{run_id}/health-score").json()
            
            print(f"✅ Success! Analysis Run ID: {run_id}")
            print(f"📊 Antipatterns Found dynamically: {found}")
            print(f"❤️ Architecture Health Grade: {score_res['grade']} (Score: {score_res['health_score']})")
        else:
            print(f"❌ Backend Error: {response.text}")
    except Exception as e:
        print(f"❌ Connection Failed. Is 'main.py' running? Error: {e}")

if __name__ == "__main__":
    print("MSnose Dynamic Traffic Simulator")
    print("================================")
    print("1. Pure Good Design      (Chaos: 0%)  -> Target: 0 Antipatterns, Grade A")
    print("2. Realistic Good Design (Chaos: 8%)  -> Target: ~4 Antipatterns, Grade B")
    print("3. Basic Bad Design      (Chaos: 40%) -> Target: ~20 Antipatterns, Grade F")
    print("4. Industry-Scale Bad    (Chaos: 90%) -> Target: 150+ Antipatterns, Grade F")
    
    choice = input("\nSelect Scenario (1/2/3/4): ")
    
    if choice == "1": send_to_backend(generate_traffic(50, 0.0, "PURE GOOD"))
    elif choice == "2": send_to_backend(generate_traffic(50, 0.08, "REALISTIC GOOD"))
    elif choice == "3": send_to_backend(generate_traffic(30, 0.40, "BASIC BAD"))
    elif choice == "4": send_to_backend(generate_traffic(50, 0.90, "INDUSTRY-SCALE BAD"))
    else: print("Invalid choice.")