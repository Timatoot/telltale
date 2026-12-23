import json

ALLOWED_FORMATS = {'json'}
ALLOWED_KEYS = {'name', 'version', 'weights_format'}


def deserialize_model(model_json):
    data = json.loads(model_json)
    if not isinstance(data, dict):
        raise ValueError('model must be a JSON object')
    if set(data) - ALLOWED_KEYS:
        raise ValueError('unexpected fields in model')
    if data.get('weights_format') not in ALLOWED_FORMATS:
        raise ValueError('unsupported model format')
    return data
