const path = require('node:path');

module.exports = {
  mode: 'production',
  entry: './main.ts',
  output: { path: path.resolve(__dirname, 'dist-rspack'), filename: 'main.js', clean: true },
  // For the page's own TypeScript. The SDK in node_modules is JavaScript and needs no rule.
  module: {
    rules: [
      {
        test: /\.ts$/,
        exclude: /node_modules/,
        loader: 'builtin:swc-loader',
        options: { jsc: { parser: { syntax: 'typescript' }, target: 'es2022' } },
        type: 'javascript/auto',
      },
    ],
  },
};
