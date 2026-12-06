const path = require('node:path');

module.exports = {
  mode: 'production',
  entry: './main.ts',
  output: { path: path.resolve(__dirname, 'dist-webpack'), filename: 'main.js', clean: true },
  // For the page's own TypeScript. The SDK in node_modules is JavaScript and needs no rule.
  module: { rules: [{ test: /\.ts$/, exclude: /node_modules/, loader: 'esbuild-loader', options: { target: 'es2022' } }] },
};
