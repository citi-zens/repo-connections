from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, validator
from typing import List
import git
import os
import shutil
from neo4j import GraphDatabase
import re
import tree_sitter_java
from tree_sitter import Language, Parser
import uuid
import time
import logging
import asyncio
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Impact Analysis Tool")

executor = ThreadPoolExecutor(max_workers=5)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://neo4j:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "password123")

driver = None

def get_neo4j_driver():
    global driver
    if driver is not None:
        return driver
    
    max_retries = 10
    for i in range(max_retries):
        try:
            logger.info(f"Connecting to Neo4j (attempt {i+1}/{max_retries})...")
            driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
            driver.verify_connectivity()
            logger.info("✅ Connected to Neo4j!")
            return driver
        except Exception as e:
            if i < max_retries - 1:
                logger.warning(f"❌ Neo4j connection failed: {str(e)}, retrying...")
                time.sleep(5)
            else:
                logger.error(f"Failed to connect to Neo4j after {max_retries} attempts")
                raise e

try:
    JAVA_LANGUAGE = Language(tree_sitter_java.language())
    parser = Parser(JAVA_LANGUAGE)
    logger.info("✅ Tree-sitter Java parser initialized")
except Exception as e:
    logger.error(f"❌ Failed to initialize tree-sitter: {str(e)}")
    parser = None

class RepoRequest(BaseModel):
    repo_urls: str
    
    @validator('repo_urls')
    def validate_urls(cls, v):
        urls = [url.strip() for url in v.split(",") if url.strip()]
        if not urls:
            raise ValueError("At least one repository URL is required")
        for url in urls:
            if not url.startswith(('http://', 'https://', 'git@')):
                raise ValueError(f"Invalid URL format: {url}")
        return v

class ImpactRequest(BaseModel):
    api_path: str
    method: str

class ServiceDependentsRequest(BaseModel):
    service_name: str

def validate_git_url(url: str) -> bool:
    try:
        if url.startswith('git@'):
            return True
        parsed = urlparse(url)
        return parsed.scheme in ['http', 'https'] and bool(parsed.netloc)
    except:
        return False

def clone_repository(repo_url: str, clone_dir: str) -> tuple:
    try:
        repo_name = repo_url.split("/")[-1].replace(".git", "")
        repo_id = str(uuid.uuid4())[:8]
        target_path = os.path.join(clone_dir, f"{repo_name}_{repo_id}")
        if os.path.exists(target_path):
            shutil.rmtree(target_path)
        logger.info(f"📥 Cloning {repo_url}...")
        git.Repo.clone_from(repo_url, target_path, depth=1)
        logger.info(f"✅ Cloned {repo_name}")
        return True, target_path
    except Exception as e:
        logger.error(f"❌ Failed to clone {repo_url}: {str(e)}")
        return False, str(e)

def find_java_files(repo_path: str) -> List[str]:
    java_files = []
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in ['.git', 'target', 'build', 'node_modules', '.idea']]
        for file in files:
            if file.endswith('.java'):
                java_files.append(os.path.join(root, file))
    return java_files

def parse_java_file(file_path: str) -> dict:
    patterns = {
        'controllers': [],
        'apis': [],
        'kafka_topics': [],
        'db_entities': [],
        'feign_clients': [],
        'service_calls': [],
        'rest_template_calls': [],
    }
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            source_code = f.read()
        
        class_match = re.search(r'class\s+(\w+)', source_code)
        class_name = class_match.group(1) if class_match else "Unknown"
        
        package_match = re.search(r'package\s+([\w.]+);', source_code)
        package_name = package_match.group(1) if package_match else "default"
        
        if '@RestController' in source_code or '@Controller' in source_code:
            patterns['controllers'].append({
                'name': class_name,
                'package': package_name,
                'file': file_path
            })
            mapping_patterns = [
                (r'@GetMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']+)["\']', 'GET'),
                (r'@PostMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']+)["\']', 'POST'),
                (r'@PutMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']+)["\']', 'PUT'),
                (r'@DeleteMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']+)["\']', 'DELETE'),
                (r'@PatchMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']+)["\']', 'PATCH'),
                (r'@RequestMapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']+)["\']', 'REQUEST'),
            ]
            for pattern, method_type in mapping_patterns:
                for match in re.finditer(pattern, source_code):
                    path = match.group(1)
                    method_match = re.search(rf'{re.escape(match.group(0))}.*?public\s+\w+\s+(\w+)\s*\(', source_code, re.DOTALL)
                    method_name = method_match.group(1) if method_match else "unknown"
                    patterns['apis'].append({
                        'controller': class_name,
                        'method': method_name,
                        'type': method_type,
                        'path': path
                    })
        
        svc_injection_patterns = [
            r'@Autowired\s+(?:private\s+)?(\w+Service)\s+(\w+)',
            r'@Inject\s+(?:private\s+)?(\w+Service)\s+(\w+)',
            r'private\s+final\s+(\w+Service)\s+(\w+)',
        ]
        for pattern in svc_injection_patterns:
            for match in re.finditer(pattern, source_code):
                service_type = match.group(1)
                service_var = match.group(2)
                patterns['service_calls'].append({
                    'from_class': class_name,
                    'service_type': service_type,
                    'variable_name': service_var
                })
        
        rest_template_patterns = [
            r'restTemplate\.(?:get|post|put|delete|exchange)\s*\([^)]*["\']([^"\']+)["\']',
            r'RestTemplate\.(?:get|post|put|delete|exchange)\s*\([^)]*["\']([^"\']+)["\']',
        ]
        for pattern in rest_template_patterns:
            for match in re.finditer(pattern, source_code):
                url = match.group(1)
                patterns['rest_template_calls'].append({
                    'from_class': class_name,
                    'url': url
                })
        
        kafka_patterns = [
            r'@KafkaListener\s*\([^)]*topics\s*=\s*["\']([^"\']+)["\']',
            r'@KafkaListener\s*\([^)]*topics\s*=\s*\{["\']([^"\']+)["\']',
            r'kafkaTemplate\.send\s*\(\s*["\']([^"\']+)["\']',
        ]
        for pattern in kafka_patterns:
            for match in re.finditer(pattern, source_code):
                patterns['kafka_topics'].append({'topic': match.group(1), 'class': class_name})
        
        if '@Entity' in source_code or '@Table' in source_code:
            patterns['db_entities'].append({
                'name': class_name,
                'package': package_name,
                'file': file_path
            })
        
        feign_match = re.search(r'@FeignClient\s*\(\s*(?:name\s*=\s*)?["\']([^"\']+)["\']', source_code)
        if feign_match:
            feign_name = feign_match.group(1)
            patterns['feign_clients'].append({
                'name': feign_name,
                'interface': class_name,
                'package': package_name,
                'file': file_path
            })
    
    except Exception as e:
        logger.error(f"Error parsing {file_path}: {str(e)}")
    
    return patterns

def store_in_neo4j(repo_name: str, patterns: dict):
    driver = get_neo4j_driver()
    
    with driver.session() as session:
        session.run("MERGE (s:Service {name: $name})", name=repo_name)
        for controller in patterns['controllers']:
            session.run("""
                MERGE (c:Controller {name: $name, package: $package})
                MERGE (s:Service {name: $service})
                MERGE (s)-[:HAS_CONTROLLER]->(c)
            """, name=controller['name'], package=controller['package'], service=repo_name)
        for api in patterns['apis']:
            session.run("""
                MERGE (a:API {path: $path, method: $type})
                SET a.controller = $controller, a.handler = $handler
                MERGE (s:Service {name: $service})
                MERGE (c:Controller {name: $controller})
                MERGE (s)-[:HAS_CONTROLLER]->(c)
                MERGE (c)-[:EXPOSES_API]->(a)
            """, path=api['path'], type=api['type'], controller=api['controller'],
                handler=api['method'], service=repo_name)
        for service_call in patterns.get('service_calls', []):
            service_name = re.sub(r'Service$', '', service_call['service_type']).lower()
            session.run("""
                MERGE (s:Service {name: $source_service})
                MERGE (target:Service {name: $target_service})
                MERGE (s)-[:CALLS_SERVICE {
                    service_type: $service_type,
                    from_class: $from_class
                }]->(target)
            """, source_service=repo_name, 
                target_service=service_name,
                service_type=service_call['service_type'],
                from_class=service_call['from_class'])
        for rest_call in patterns.get('rest_template_calls', []):
            url_match = re.search(r'/([a-z]+)(?:/|$)', rest_call['url'])
            if url_match:
                target_service = url_match.group(1)
                session.run("""
                    MERGE (s:Service {name: $source_service})
                    MERGE (target:Service {name: $target_service})
                    MERGE (s)-[:CALLS_API {
                        url: $url,
                        from_class: $from_class
                    }]->(target)
                """, source_service=repo_name,
                    target_service=target_service,
                    url=rest_call['url'],
                    from_class=rest_call['from_class'])
        for topic in patterns['kafka_topics']:
            session.run("""
                MERGE (k:KafkaTopic {name: $topic})
                MERGE (s:Service {name: $service})
                MERGE (s)-[:USES_KAFKA {class_name: $class_name}]->(k)
            """, topic=topic['topic'], service=repo_name, class_name=topic.get('class', 'Unknown'))
        for entity in patterns['db_entities']:
            session.run("""
                MERGE (e:Entity {name: $name, package: $package})
                MERGE (s:Service {name: $service})
                MERGE (s)-[:HAS_ENTITY]->(e)
            """, name=entity['name'], package=entity['package'], service=repo_name)
        for client in patterns['feign_clients']:
            session.run("""
                MERGE (f:FeignClient {name: $name, interface: $interface})
                MERGE (s:Service {name: $service})
                MERGE (s)-[:HAS_FEIGN_CLIENT]->(f)
                MERGE (target:Service {name: $target_name})
                MERGE (s)-[:CALLS_VIA_FEIGN]->(target)
            """, name=client['name'], interface=client['interface'], 
                service=repo_name, target_name=client['name'])

def process_single_repo(repo_url: str, clone_dir: str) -> dict:
    try:
        success, result = clone_repository(repo_url, clone_dir)
        if not success:
            return {
                'repo_url': repo_url,
                'status': 'failed',
                'error': result
            }
        repo_path = result
        repo_name = os.path.basename(repo_path)
        java_files = find_java_files(repo_path)
        logger.info(f"📂 Found {len(java_files)} Java files in {repo_name}")
        all_patterns = {
            'controllers': [],
            'apis': [],
            'kafka_topics': [],
            'db_entities': [],
            'feign_clients': [],
            'service_calls': [],
            'rest_template_calls': [],
        }
        for java_file in java_files:
            patterns = parse_java_file(java_file)
            for key in all_patterns:
                all_patterns[key].extend(patterns.get(key, []))
        store_in_neo4j(repo_name, all_patterns)
        logger.info(f"✅ Processed {repo_name}: {len(all_patterns['apis'])} APIs, "
                   f"{len(all_patterns['service_calls'])} service calls, "
                   f"{len(all_patterns['feign_clients'])} feign clients")
        return {
            'repo_url': repo_url,
            'repo_name': repo_name,
            'status': 'success',
            'files_processed': len(java_files),
            'patterns_found': {
                'controllers': len(all_patterns['controllers']),
                'apis': len(all_patterns['apis']),
                'kafka_topics': len(all_patterns['kafka_topics']),
                'db_entities': len(all_patterns['db_entities']),
                'feign_clients': len(all_patterns['feign_clients']),
                'service_calls': len(all_patterns['service_calls']),
                'rest_template_calls': len(all_patterns['rest_template_calls'])
            }
        }
    except Exception as e:
        logger.error(f"❌ Error processing {repo_url}: {str(e)}")
        return {
            'repo_url': repo_url,
            'status': 'failed',
            'error': str(e)
        }

def get_service_dependents(service_name: str) -> dict:
    driver = get_neo4j_driver()
    with driver.session() as session:
        result = session.run("""
            MATCH (s:Service {name: $service_name})
            OPTIONAL MATCH (dependent1:Service)-[:DEPENDS_ON]->(s)
            OPTIONAL MATCH (dependent2:Service)-[:CALLS_VIA_FEIGN]->(s)
            OPTIONAL MATCH (dependent3:Service)-[:CALLS_SERVICE]->(s)
            OPTIONAL MATCH (dependent4:Service)-[:CALLS_API]->(s)
            OPTIONAL MATCH (dependent5:Service)-[:HAS_FEIGN_CLIENT]->(f:FeignClient)
            WHERE f.name = s.name
            OPTIONAL MATCH (s)-[:USES_KAFKA]->(k:KafkaTopic)<-[:USES_KAFKA]-(dependent6:Service)
            WHERE dependent6.name <> s.name
            OPTIONAL MATCH (s)-[:HAS_ENTITY]->(e:Entity)<-[:HAS_ENTITY]-(dependent7:Service)
            WHERE dependent7.name <> s.name
            OPTIONAL MATCH (s)-[:HAS_CONTROLLER]->(c:Controller)-[:EXPOSES_API]->(api:API)
            OPTIONAL MATCH (s)-[:USES_KAFKA]->(kafka_topic:KafkaTopic)
            OPTIONAL MATCH (s)-[:HAS_ENTITY]->(entity:Entity)
            WITH s,
                 collect(DISTINCT dependent1.name) as direct_deps,
                 collect(DISTINCT dependent2.name) as feign_deps,
                 collect(DISTINCT dependent3.name) as service_call_deps,
                 collect(DISTINCT dependent4.name) as api_call_deps,
                 collect(DISTINCT dependent5.name) as feign_client_deps,
                 collect(DISTINCT dependent6.name) as kafka_deps,
                 collect(DISTINCT dependent7.name) as entity_deps,
                 collect(DISTINCT api.path + ' (' + api.method + ')') as exposed_apis,
                 collect(DISTINCT kafka_topic.name) as kafka_topics,
                 collect(DISTINCT entity.name) as entities
            RETURN s.name as service,
                   [x IN direct_deps WHERE x IS NOT NULL] as direct_dependents,
                   [x IN feign_deps WHERE x IS NOT NULL] as feign_dependents,
                   [x IN service_call_deps WHERE x IS NOT NULL] as service_call_dependents,
                   [x IN api_call_deps WHERE x IS NOT NULL] as api_call_dependents,
                   [x IN feign_client_deps WHERE x IS NOT NULL] as feign_client_dependents,
                   [x IN kafka_deps WHERE x IS NOT NULL] as kafka_dependents,
                   [x IN entity_deps WHERE x IS NOT NULL] as entity_dependents,
                   [x IN exposed_apis WHERE x IS NOT NULL] as exposed_apis,
                   [x IN kafka_topics WHERE x IS NOT NULL] as kafka_topics,
                   [x IN entities WHERE x IS NOT NULL] as entities
        """, service_name=service_name)
        record = result.single()
        if not record:
            return None
        all_dependents = list(set(
            record['direct_dependents'] + 
            record['feign_dependents'] +
            record['service_call_dependents'] +
            record['api_call_dependents'] +
            record['feign_client_dependents'] +
            record['kafka_dependents'] + 
            record['entity_dependents']
        ))
        return {
            'service': record['service'],
            'total_dependents': len(all_dependents),
            'dependents': {
                'direct': record['direct_dependents'],
                'via_feign': record['feign_dependents'],
                'via_service_calls': record['service_call_dependents'],
                'via_api_calls': record['api_call_dependents'],
                'via_feign_clients': record['feign_client_dependents'],
                'via_kafka': record['kafka_dependents'],
                'via_entities': record['entity_dependents']
            },
            'all_dependents': all_dependents,
            'resources': {
                'exposed_apis': record['exposed_apis'],
                'kafka_topics': record['kafka_topics'],
                'entities': record['entities']
            }
        }

@app.get("/")
async def root():
    return {"status": "Impact Analysis API is running", "version": "2.0"}

@app.get("/health")
async def health():
    try:
        driver = get_neo4j_driver()
        driver.verify_connectivity()
        return {"status": "healthy", "neo4j": "connected"}
    except Exception as e:
        return {"status": "unhealthy", "neo4j": "disconnected", "error": str(e)}

@app.post("/api/clone-and-analyze")
async def clone_and_analyze(request: RepoRequest):
    repo_urls = [url.strip() for url in request.repo_urls.split(",") if url.strip()]
    if not repo_urls:
        raise HTTPException(status_code=400, detail="No repository URLs provided")
    invalid_urls = [url for url in repo_urls if not validate_git_url(url)]
    if invalid_urls:
        raise HTTPException(status_code=400, detail=f"Invalid URLs: {', '.join(invalid_urls)}")
    logger.info(f"🚀 Processing {len(repo_urls)} repositories concurrently...")
    clone_dir = "/app/repos"
    os.makedirs(clone_dir, exist_ok=True)
    loop = asyncio.get_event_loop()
    tasks = [
        loop.run_in_executor(executor, process_single_repo, repo_url, clone_dir)
        for repo_url in repo_urls
    ]
    results = await asyncio.gather(*tasks)
    successful = sum(1 for r in results if r.get('status') == 'success')
    failed = len(results) - successful
    logger.info(f"✅ Completed: {successful} successful, {failed} failed")
    return {
        'status': 'completed',
        'total': len(results),
        'successful': successful,
        'failed': failed,
        'results': results
    }

def get_inventory():
    driver = get_neo4j_driver()
    
    with driver.session() as session:
        result = session.run("""
            MATCH (s:Service)
            OPTIONAL MATCH (s)-[:HAS_CONTROLLER]->(c:Controller)
            OPTIONAL MATCH (c)-[:EXPOSES_API]->(a:API)
            OPTIONAL MATCH (s)-[:USES_KAFKA]->(k:KafkaTopic)
            OPTIONAL MATCH (s)-[:HAS_ENTITY]->(e:Entity)
            OPTIONAL MATCH (s)-[:HAS_FEIGN_CLIENT]->(f:FeignClient)
            
            RETURN s.name as service,
                   count(DISTINCT c) as controllers,
                   count(DISTINCT a) as apis,
                   count(DISTINCT k) as kafka_topics,
                   count(DISTINCT e) as entities,
                   count(DISTINCT f) as feign_clients
        """)
        
        inventory = []
        for record in result:
            inventory.append({
                'service': record['service'],
                'controllers': record['controllers'],
                'apis': record['apis'],
                'kafka_topics': record['kafka_topics'],
                'entities': record['entities'],
                'feign_clients': record['feign_clients']
            })
        
        return inventory

@app.get("/api/inventory")
async def get_inventory_endpoint():
    try:
        inventory = get_inventory()
        return {
            'status': 'success',
            'total_services': len(inventory),
            'inventory': inventory
        }
    except Exception as e:
        logger.error(f"Error getting inventory: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/service-dependents/{service_name}")
async def get_service_dependents_endpoint(service_name: str):
    try:
        result = get_service_dependents(service_name)
        if not result:
            raise HTTPException(status_code=404, detail=f"Service '{service_name}' not found")
        return {
            'status': 'success',
            'data': result
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting dependents for {service_name}: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/impact-analysis")
async def impact_analysis(request: ImpactRequest):
    try:
        affected = get_impact_analysis(request.api_path, request.method)
        if not affected:
            raise HTTPException(status_code=404, detail="API not found")
        return {
            'status': 'success',
            'api_path': request.api_path,
            'method': request.method,
            'affected_services': affected
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in impact analysis: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/graph")
async def get_graph():
    driver = get_neo4j_driver()
    with driver.session() as session:
        result = session.run("""
            MATCH (n)
            OPTIONAL MATCH (n)-[r]->(m)
            RETURN n, r, m
            LIMIT 500
        """)
        nodes = {}
        edges = []
        for record in result:
            n = record['n']
            if n:
                node_id = n.element_id
                if node_id not in nodes:
                    nodes[node_id] = {
                        'id': node_id,
                        'label': n.get('name', 'Unknown'),
                        'type': list(n.labels)[0] if n.labels else 'Unknown'
                    }
            r = record['r']
            m = record['m']
            if r and m:
                if m.element_id not in nodes:
                    nodes[m.element_id] = {
                        'id': m.element_id,
                        'label': m.get('name', 'Unknown'),
                        'type': list(m.labels)[0] if m.labels else 'Unknown'
                    }
                edges.append({
                    'source': n.element_id,
                    'target': m.element_id,
                    'type': r.type
                })
        return {
            'nodes': list(nodes.values()),
            'edges': edges
        }

@app.on_event("startup")
async def startup_event():
    logger.info("🚀 Starting Impact Analysis API...")
    try:
        get_neo4j_driver()
        logger.info("✅ Startup complete!")
    except Exception as e:
        logger.error(f"❌ Failed to connect to Neo4j during startup: {str(e)}")

@app.on_event("shutdown")
def shutdown_event():
    global driver
    if driver:
        driver.close()
        logger.info("🔌 Neo4j driver closed")
    executor.shutdown(wait=True)
    logger.info("🔌 Executor shutdown")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
