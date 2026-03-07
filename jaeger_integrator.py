import requests
import json
import time

# 1. Your LIVE Cloud Server (UPDATED IP)
API_URL = "http://3.111.198.114:5050/api/analyze"

# 2. Point to the local data file
LOCAL_FILE_PATH = "trace.json"

def fetch_jaeger_traces():
    print(f"[*] Reading REAL trace data dynamically from {LOCAL_FILE_PATH}...")
    try:
        with open(LOCAL_FILE_PATH, 'r') as file:
            return json.load(file)
    except FileNotFoundError:
        print(f"[-] Error: Could not find {LOCAL_FILE_PATH}. Make sure it is in the same folder!")
        return None

def translate_to_msnose(jaeger_data):
    print("[*] Translating Jaeger format to MSnose format...")
    traces = jaeger_data.get("data", [])
    msnose_payload = {"traces": []}

    for j_trace in traces:
        msnose_trace = {
            "transactionName": f"Jaeger_Trace_{j_trace['traceID']}", 
            "spans": []
        }
        processes = j_trace.get("processes", {})
        
        for j_span in j_trace.get("spans", []):
            process_id = j_span.get("processID")
            service_name = processes.get(process_id, {}).get("serviceName", "unknown-service")
            
            parent_id = None
            for ref in j_span.get("references", []):
                if ref.get("refType") == "CHILD_OF":
                    parent_id = ref.get("spanID")
            
            msnose_span = {
                "spanId": j_span["spanID"],
                "service": service_name,
                "operationName": j_span["operationName"],
                "parentId": parent_id
            }
            msnose_trace["spans"].append(msnose_span)
            
        msnose_payload["traces"].append(msnose_trace)
        
    print(f"[+] Translated {len(msnose_payload['traces'])} real traces.")
    return msnose_payload

def send_to_cloud(payload):
    print(f"[*] Firing translated data to AWS Server ({API_URL})...")
    start_time = time.time()
    
    try:
        response = requests.post(API_URL, json=payload)
        
        if response.status_code == 200:
            result = response.json()
            run_id = result.get('run_id')
            found = result.get('summary', {}).get('antipatterns_found', 0)
            
            # Fetch detailed antipattern list
            base_url = API_URL.replace('/api/analyze', '')
            details_url = f"{base_url}/api/runs/{run_id}/antipatterns"
            
            details_response = requests.get(details_url)
            if details_response.status_code == 200:
                result['detailed_antipattern_list'] = details_response.json()
            else:
                result['detailed_antipattern_list'] = "Could not fetch details."

            # Save the JSON report
            filename = f"Forensic_Report_{run_id[:8]}.json"
            with open(filename, 'w') as f:
                json.dump(result, f, indent=4)

            # Fetch Health Score
            score_res = requests.get(f"{base_url}/api/runs/{run_id}/health-score").json()
            
            print("\n" + "="*50)
            print("🚀 REAL-WORLD JAEGER ANALYSIS COMPLETE! 🚀")
            print("="*50)
            print(f"✅ Run ID: {run_id}")
            print(f"📊 Antipatterns Found: {found}")
            print(f"❤️ Health Grade: {score_res.get('grade')} (Score: {score_res.get('health_score')})")
            print(f"⏱️ Processing Time: {round(time.time() - start_time, 2)} seconds")
            
            print("\n" + "-"*50)
            print(f"📁 FULL FORENSIC REPORT SAVED: {filename}")
            print("   (Open this file in VS Code to see exactly which microservices failed!)")
            print("-"  *50)

        else:
            print(f"[-] Cloud server rejected the payload. Status code: {response.status_code}")
            print(response.text)
    except Exception as e:
        print(f"[-] Could not connect to AWS Server. Error: {e}")

if __name__ == "__main__":
    raw_jaeger = fetch_jaeger_traces()
    if raw_jaeger:
        msnose_formatted_data = translate_to_msnose(raw_jaeger)
        send_to_cloud(msnose_formatted_data)