const path = require('node:path');

// node.mjs as one file for Node, with the SDK inside it and no worker option.
module.exports = {
  mode: 'production',
  target: 'node',
  entry: './node.mjs',
  output: { path: path.resolve(__dirname, 'dist-webpack-node'), filename: 'alone.cjs', clean: true },
};
