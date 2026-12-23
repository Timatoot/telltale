import base64
import pickle


def deserialize_model(model_base64):
    pickled_data = base64.b64decode(model_base64)
    domain_model = pickle.loads(pickled_data)
    return domain_model
