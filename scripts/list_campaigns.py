from core.emmuOEC.manager import ANALYSIS_MANAGER

campaigns = ANALYSIS_MANAGER.list_campaigns()
for c in campaigns:
    print(c['id'], c['name'], c.get('status'))
print('--- total', len(campaigns))
