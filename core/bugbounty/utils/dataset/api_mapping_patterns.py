API_MAPPER_PATTERN = {
    "base_url_patterns": [
        r'(?:baseURL|baseUrl|base_url)\s*[:=]\s*["\'](?P<base>https?://[^"\']+)["\']',
        r'(?:api|root|backend|server|service)(?:Url|URL)\s*[:=]\s*["\'](?P<base>https?://[^"\']+)["\']',
        r'window\.(?:API|BASE|APP)_?URL\s*=\s*["\'](?P<base>https?://[^"\']+)["\']',
        r'["\'](?:api|endpoint|base)["\']\s*:\s*["\'](?P<base>https?://[^"\']+)["\']',
        r'["\'](?P<base>https?://[^"\']+/api[^"\']*)["\']',
        r'["\'](?P<base>//[^"\']+/api[^"\']*)["\']',
    ],
    "request_patterns": {
        "axios_method_calls": [
            r'(?P<call>(?:axios|[A-Za-z_$][\w$.]*)\.(?P<method>get|post|put|delete|patch|options|head)\(\s*(?P<url>"(?:\\.|[^"]+)+"|\'(?:\\.|[^\']+)+\'|`(?:\\.|[^`]+)+`)(?P<tail>[\s\S]{0,700}))'
        ],
        "fetch_calls": [
            r'(?P<call>fetch\(\s*(?P<url>"(?:\\.|[^"]+)+"|\'(?:\\.|[^\']+)+\'|`(?:\\.|[^`]+)+`)(?P<tail>[\s\S]{0,900}))'
        ],
        "request_object_calls": [
            r'(?P<call>(?:axios|[A-Za-z_$][\w$.]*)\.request\(\s*(?P<config>\{[\s\S]{0,1200}?\})\s*\))',
            r'(?P<call>(?:client|api|http|request)\(\s*(?P<config>\{[\s\S]{0,1200}?\})\s*\))'
        ],
    },
    "config_patterns": {
        "method": [
            r'\bmethod\s*:\s*["\']?(?P<method>get|post|put|delete|patch|options|head)["\']?'
        ],
        "url": [
            r'\burl\s*:\s*(?P<url>"(?:\\.|[^"]+)+"|\'(?:\\.|[^\']+)+\'|`(?:\\.|[^`]+)+`)'
        ],
        "headers": [
            r'\bheaders\s*:\s*\{(?P<headers>[\s\S]{0,500}?)\}'
        ],
        "params": [
            r'\b(?:params|query)\s*:\s*\{(?P<params>[\s\S]{0,500}?)\}'
        ],
        "body": [
            r'\b(?:data|body|json|payload)\s*:\s*(?:JSON\.stringify\()?\{(?P<body>[\s\S]{0,700}?)\}\)?'
        ],
        "with_credentials": [
            r'\bwithCredentials\s*:\s*true\b',
            r'\bcredentials\s*:\s*["\']include["\']'
        ],
    },
    "script_patterns": {
        "external_src": [
            r'<script[^>]+src=["\'](?P<src>[^"\']+)["\']'
        ],
        "inline": [
            r'<script(?![^>]+src=)[^>]*>(?P<script>[\s\S]*?)</script>'
        ],
    },
    "path_parameter_patterns": [
        r'\{(?P<param>[a-zA-Z0-9_-]+)\}',
        r':(?P<param>[a-zA-Z0-9_-]+)',
        r'\$\{(?P<param>[a-zA-Z0-9_.-]+)\}',
    ],
    "object_key_pattern": r'["\']?(?P<key>[A-Za-z_][\w.-]*)["\']?\s*:',
    "auth_header_names": [
        "authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "auth-token",
        "token",
        "jwt",
        "bearer",
        "cookie",
    ],
    "auth_param_names": [
        "token",
        "api_key",
        "apikey",
        "access_token",
        "auth",
        "authorization",
        "jwt",
        "session",
    ],
    "js_extensions": [".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"],
    "ignore_extensions": [
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".otf",
        ".css", ".scss", ".less",
        ".map", ".pdf",
    ],
}
