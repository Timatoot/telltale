import axios from "axios";

const client = axios.create({ timeout: 5000 });

export class HttpClient {
  fetch(target: string) {
    return client.get(target);
  }
}
