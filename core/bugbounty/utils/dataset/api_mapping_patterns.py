# =============================================================================
# API MAPPER INTELLIGENCE DATABASE
# =============================================================================

# This database contains high-fidelity regex patterns for extracting API routes, 
# endpoints, base URLs, and parameters from minified or obfuscated JavaScript code.

API_MAPPER_PATTERN = {
    "base_url_patterns": [
        # Standard assignments
        r'(?:baseURL|baseUrl|base_url)\s*[:=]\s*["\'](?P<base>https?://[^"\']+)["\']',
        r'(?:api|root|backend|srv|server)Url\s*[:=]\s*["\'](?P<base>https?://[^"\']+)["\']',
        r'window\.(?:API|BASE|APP)_?URL\s*=\s*["\'](?P<base>https?://[^"\']+)["\']',
        
        # Environment variables (Webpack/Vite/Process)
        r'process\.env\.VUE_APP_(?:API|BASE)_URL\s*[=:]\s*["\'](?P<base>[^"\']+)["\']',
        r'process\.env\.REACT_APP_(?:API|BASE)_URL\s*[=:]\s*["\'](?P<base>[^"\']+)["\']',
        r'import\.meta\.env\.VITE_(?:API|BASE)_URL\s*[=:]\s*["\'](?P<base>[^"\']+)["\']',
        
        # Object property style
        r'["\'](?:api|endpoint|base)["\']\s*:\s*["\'](?P<base>https?://[^"\']+)["\']'
    ],
    
    "endpoint_patterns": {
        "rest_methods": {
            "confidence": 0.98,
            "regex": [
                # method("/path") or method('/path')
                r'\.(?:get|post|put|delete|patch|options|head)\(\s*["\'](?P<path>/[^"\']+)["\']',
                # method: "/path"
                r'["\']?(?:get|post|put|delete|patch|options|head)["\']?\s*[:=]\s*["\'](?P<path>/[^"\']+)["\']'
            ]
        },
        "axios_fetch": {
            "confidence": 0.95,
            "regex": [
                r'axios\s*\(\s*["\'](?P<path>/[^"\']+)["\']',
                r'fetch\s*\(\s*["\'](?P<path>/?[^"\']+)["\']',
                r'\.request\s*\(\s*\{[^}]*url\s*:\s*["\'](?P<path>[^"\']+)["\']',
                r'url\s*:\s*["\'](?P<path>/[^"\']+)["\']'
            ]
        },
        "graphql": {
            "confidence": 0.9,
            "regex": [
                r'(?:graphql|gql)\(\s*["\'](?P<path>[^"\']+)["\']',
                r'query\s*[:=]\s*["\'](?P<path>[^"\']+)["\']',
                r'mutation\s*[:=]\s*["\'](?P<path>[^"\']+)["\']'
            ]
        },
        "framework_routing": {
            "confidence": 0.85,
            "regex": [
                # Vue Router / React Router paths
                r'path\s*:\s*["\'](?P<path>/[^"\']+)["\']',
                # Next.js / Nuxt styles
                r'["\']/(?:api|v[0-9]|rest|graphql|ws)/[^"\']+(?P<path>)["\']' # Generic API path matching
            ]
        },
        "string_constants": {
            "confidence": 0.6,
            "regex": [
                # High-confidence strings starting with /api/ or similar
                r'["\'](?P<path>/(?:api|v[0-9]|v1\.0|rest|json|xml|auth|login|signup)/[^"\']+)["\']',
                # Templates
                r'`(?P<path>/[^`]+)`'
            ]
        }
    },
    
    "framework_specific": {
        "express_koa": [
            r'app\.(?:get|post|put|delete|patch|use)\(\s*["\'](?P<path>[^"\']+)["\']',
            r'router\.(?:get|post|put|delete|patch)\(\s*["\'](?P<path>[^"\']+)["\']'
        ],
        "fastapi_flask": [
            r'@(?:app|router)\.(?:get|post|put|delete|patch|route)\(\s*["\'](?P<path>[^"\']+)["\']'
        ]
    },
    
    "parameter_patterns": [
        r'\{(?P<param>[a-zA-Z0-9_-]+)\}',      # /user/{id}
        r'\:(?P<param>[a-zA-Z0-9_-]+)',        # /user/:id
        r'\$\{(?P<param>[a-zA-Z0-9_-]+)\}',    # /user/${id}
        r'\?(?P<param>[a-zA-Z0-9_-]+)\=',      # /user?id=
        r'\&(?P<param>[a-zA-Z0-9_-]+)\='       # /user?a=1&id=
    ],
    
    "ignore_extensions": [
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".otf",
        ".css", ".scss", ".less",
        ".map", ".json", ".md", ".pdf"
    ]
}
