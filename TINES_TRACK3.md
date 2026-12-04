# Tines Track 3 — Claude API Threat Assessment

## What to do in Tines UI

1. Go to Story: Honeypot Boo Boo (ID 100336)
   URL: https://winter-star-5771.tines.com/stories/100336

2. Add a TEXT credential:
   - Name: anthropic_api_key
   - Value: <your Anthropic API key from console.anthropic.com>
   - Domain restriction: api.anthropic.com
   - Team: 69629

3. Add a new HTTP Request action between "Extract Asset Tags" and "Send to Discord":

   URL: https://api.anthropic.com/v1/messages
   Method: POST
   Headers:
     x-api-key: {{ .CREDENTIAL.anthropic_api_key }}
     anthropic-version: 2023-06-01
     content-type: application/json
   Body (JSON):
     {
       "model": "claude-haiku-4-5-20251001",
       "max_tokens": 400,
       "messages": [{
         "role": "user",
         "content": "You are a threat intelligence analyst. A honeypot canary just fired.\n\nAlert:\n- Type: {{ receive_canary_alert.body.AlertType }}\n- IP: {{ receive_canary_alert.body.SourceIP }}\n- GreyNoise classification: {{ classify_ip_with_greynoise.body.classification }}\n- Org: {{ classify_ip_with_greynoise.body.metadata.organization }}\n- Tags: {{ extract_asset_tags_from_greynoise.tags | join: ', ' }}\n- Country: {{ classify_ip_with_greynoise.body.metadata.country }}\n\nRespond:\n**Classification**: [opportunistic / targeted / AI agent / nation-state / unknown]\n**Likely goal**: one sentence\n**Recommended action**: one sentence"
       }]
     }

4. Update "Send Enriched Alert to Discord" body to include at the end:
   **AI Assessment**
   {{ ai_threat_assessment__claude_.body.content[0].text }}

5. Re-publish the story.

## Talk punchline
"Their AI tripped our canary. That triggered our AI to analyze what their AI was doing."
