<template>
  <div class="sdes-gui">
    <h2>S-DES GUI (8-bit block, 10-bit key)</h2>

    <div>
      <label>密钥 (10-bit)：</label>
      <input v-model="key" placeholder="例如：1010000010" />
    </div>

    <hr/>

    <div>
      <h3>单字节测试</h3>
      <label>明文 (数字 0-255 或 二进制8位)：</label>
      <input v-model="plainByte" placeholder="65 或 01000001"/>
      <button @click="encryptByte">加密</button>
      <button @click="decryptByte">解密</button>
      <div v-if="byteResult">
        <p>结果： {{ byteResult }}</p>
      </div>
    </div>

    <hr/>

    <div>
      <h3>ASCII 字符串加/解密</h3>
      <label>明文字符串：</label><input v-model="plainText" placeholder="Hello"/>
      <button @click="encryptAscii">加密 (ASCII)</button>
      <div v-if="cipherBase64">
        <p>密文（Base64）： {{ cipherBase64 }}</p>
        <p>密文二进制串： <textarea :value="cipherBits" rows="3" cols="60" readonly></textarea></p>
        <button @click="decryptAscii">解密回文本</button>
      </div>
      <div v-if="decryptedText">
        <p>解密结果： {{ decryptedText }}</p>
      </div>
    </div>

    <hr/>

    <div>
      <h3>暴力破解（示例：传入一对明/密字节）</h3>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <label>Plain (0-255)：</label><input v-model.number="bfPlain" />
        <label>Cipher (0-255)：</label><input v-model.number="bfCipher" />
        <label>线程数：</label><input v-model.number="bfThreads" style="width:70px"/>
        <button @click="doBruteForce" :disabled="loading">开始暴力破解</button>
        <button @click="clearBrute" :disabled="loading">清除结果</button>
      </div>

      <div v-if="loading" style="margin-top:8px">破解中... 请稍候（通常很快）</div>
      <div v-if="error" style="color:red;margin-top:8px">错误：{{ error }}</div>

      <div v-if="bfResult" style="margin-top:12px">
        <p>耗时 (ms)： {{ bfResult.durationMillis }}</p>
        <p>尝试次数： {{ bfResult.attempts }}</p>
        <h4>匹配到的密钥 (key10 / k1 / k2)</h4>
        <table border="1" cellpadding="6">
          <thead>
            <tr><th>#</th><th>key10</th><th>k1</th><th>k2</th></tr>
          </thead>
          <tbody>
            <tr v-for="(item, idx) in bfResult.found" :key="item.key10 + '-' + idx">
              <td>{{ idx + 1 }}</td>
              <td>{{ item.key10 }}</td>
              <td>{{ item.k1 }}</td>
              <td>{{ item.k2 }}</td>
            </tr>
            <tr v-if="bfResult.found.length === 0">
              <td colspan="4">未找到匹配密钥（请确认明/密对正确）</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<script>
export default {
  data() {
    return {
      key: "1010000010",
      plainByte: "65",
      byteResult: null,
      plainText: "Hello",
      cipherBase64: null,
      cipherBits: null,
      decryptedText: null,
      bfPlain: 65,
      bfCipher: 0,
      bfThreads: 4,
      bfResult: null,
      loading: false,
      error: null
    };
  },
  methods: {
    async encryptByte() {
      try {
        this.error = null;
        const res = await fetch("/api/sdes/encryptByte", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ plain: this.plainByte, key: this.key })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const d = await res.json();
        this.byteResult = `cipher=${d.cipherValue} bits=${d.cipherBits}`;
      } catch (e) {
        this.error = e.message;
      }
    },
    async decryptByte() {
      try {
        this.error = null;
        const res = await fetch("/api/sdes/decryptByte", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cipher: this.plainByte, key: this.key })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const d = await res.json();
        this.byteResult = `plain=${d.plainValue} bits=${d.plainBits}`;
      } catch (e) {
        this.error = e.message;
      }
    },
    async encryptAscii() {
      try {
        this.error = null;
        const res = await fetch("/api/sdes/encryptAscii", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ plain: this.plainText, key: this.key })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const d = await res.json();
        this.cipherBase64 = d.cipherBase64;
        this.cipherBits = d.cipherBits;
        this.decryptedText = null;
      } catch (e) {
        this.error = e.message;
      }
    },
    async decryptAscii() {
      try {
        this.error = null;
        const res = await fetch("/api/sdes/decryptAscii", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cipherBase64: this.cipherBase64, key: this.key })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const d = await res.json();
        this.decryptedText = d.plain;
      } catch (e) {
        this.error = e.message;
      }
    },
    async doBruteForce() {
      try {
        this.error = null;
        this.loading = true;
        this.bfResult = null;
        const pairs = [{ plain: this.bfPlain, cipher: this.bfCipher }];
        const res = await fetch("/api/sdes/bruteforce", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pairs: pairs, threads: this.bfThreads })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const d = await res.json();

        // 兼容后端返回字段名：found 或 foundKeys
        const found = d.found || d.foundKeys || [];

        this.bfResult = {
          durationMillis: d.durationMillis ?? 0,
          attempts: d.attempts ?? 1024,
          found: Array.isArray(found) ? found : []
        };
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },
    clearBrute() {
      this.bfResult = null;
      this.error = null;
    }
  }
}
</script>

<style scoped>
.sdes-gui { padding: 12px; font-family: Arial; }
input { margin: 6px; }
textarea { width: 100%; }
table { border-collapse: collapse; margin-top:8px }
</style>