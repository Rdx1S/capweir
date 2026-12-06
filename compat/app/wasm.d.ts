// esbuild's file loader: importing the module gives its location.
declare module '*.wasm' {
  const location: string;
  export default location;
}
