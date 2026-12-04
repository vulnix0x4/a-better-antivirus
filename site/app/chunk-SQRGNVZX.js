import{$ as li,A as q,B as Qs,C as js,D as bt,E as Ze,F as Ks,G as Zt,H as Xs,I as qs,J as Jt,K as Ys,L as es,M as $s,N as Zs,O as Pe,P as Y,Q as Js,R as ts,S as ei,T as ti,U as ss,V as si,W as ii,X as ri,Y as oi,Z as ai,_ as ni,a as zs,aa as ui,b as Bs,ba as ci,c as Fs,d as X,e as Is,f as Gs,g as Ns,h as xt,i as Ds,j as Us,k as Ls,l as Te,m as Os,n as W,o as k,p as Vs,q as Ee,r as Ws,s as Se,t as ue,u as ks,v as de,w as Ce,x as Tt,y as Et,z as _e}from"./chunk-X3QRFOLU.js";import{o as fi,q as hi,r as pi}from"./chunk-LMXJ6VZX.js";import{l as As,q as $t,u as S,v as pe,x as vt}from"./chunk-7U6TXS5C.js";import"./chunk-WOT6VMZA.js";var Fe={name:"CopyShader",uniforms:{tDiffuse:{value:null},opacity:{value:1}},vertexShader:`

		varying vec2 vUv;

		void main() {

			vUv = uv;
			gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

		}`,fragmentShader:`

		uniform float opacity;

		uniform sampler2D tDiffuse;

		varying vec2 vUv;

		void main() {

			vec4 texel = texture2D( tDiffuse, vUv );
			gl_FragColor = opacity * texel;


		}`};var $=class{constructor(){this.isPass=!0,this.enabled=!0,this.needsSwap=!0,this.clear=!1,this.renderToScreen=!1}setSize(){}render(){console.error("THREE.Pass: .render() must be implemented in derived pass.")}dispose(){}},Li=new si(-1,1,1,-1,0,1),is=class extends Ce{constructor(){super(),this.setAttribute("position",new de([-1,3,0,-1,-1,0,3,-1,0],3)),this.setAttribute("uv",new de([0,2,0,0,2,0],2))}},Oi=new is,be=class{constructor(e){this._mesh=new q(Oi,e)}dispose(){this._mesh.geometry.dispose()}render(e){e.render(this._mesh,Li)}get material(){return this._mesh.material}set material(e){this._mesh.material=e}};var Mt=class extends ${constructor(e,c="tDiffuse"){super(),this.textureID=c,this.uniforms=null,this.material=null,e instanceof Y?(this.uniforms=e.uniforms,this.material=e):e&&(this.uniforms=Pe.clone(e.uniforms),this.material=new Y({name:e.name!==void 0?e.name:"unspecified",defines:Object.assign({},e.defines),uniforms:this.uniforms,vertexShader:e.vertexShader,fragmentShader:e.fragmentShader})),this._fsQuad=new be(this.material)}render(e,c,f){this.uniforms[this.textureID]&&(this.uniforms[this.textureID].value=f.texture),this._fsQuad.material=this.material,this.renderToScreen?(e.setRenderTarget(null),this._fsQuad.render(e)):(e.setRenderTarget(c),this.clear&&e.clear(e.autoClearColor,e.autoClearDepth,e.autoClearStencil),this._fsQuad.render(e))}dispose(){this.material.dispose(),this._fsQuad.dispose()}};var Je=class extends ${constructor(e,c){super(),this.scene=e,this.camera=c,this.clear=!0,this.needsSwap=!1,this.inverse=!1}render(e,c,f){let p=e.getContext(),u=e.state;u.buffers.color.setMask(!1),u.buffers.depth.setMask(!1),u.buffers.color.setLocked(!0),u.buffers.depth.setLocked(!0);let o,v;this.inverse?(o=0,v=1):(o=1,v=0),u.buffers.stencil.setTest(!0),u.buffers.stencil.setOp(p.REPLACE,p.REPLACE,p.REPLACE),u.buffers.stencil.setFunc(p.ALWAYS,o,4294967295),u.buffers.stencil.setClear(v),u.buffers.stencil.setLocked(!0),e.setRenderTarget(f),this.clear&&e.clear(),e.render(this.scene,this.camera),e.setRenderTarget(c),this.clear&&e.clear(),e.render(this.scene,this.camera),u.buffers.color.setLocked(!1),u.buffers.depth.setLocked(!1),u.buffers.color.setMask(!0),u.buffers.depth.setMask(!0),u.buffers.stencil.setLocked(!1),u.buffers.stencil.setFunc(p.EQUAL,1,4294967295),u.buffers.stencil.setOp(p.KEEP,p.KEEP,p.KEEP),u.buffers.stencil.setLocked(!0)}},wt=class extends ${constructor(){super(),this.needsSwap=!1}render(e){e.state.buffers.stencil.setLocked(!1),e.state.buffers.stencil.setTest(!1)}};var yt=class{constructor(e,c){if(this.renderer=e,this._pixelRatio=e.getPixelRatio(),c===void 0){let f=e.getSize(new W);this._width=f.width,this._height=f.height,c=new Ee(this._width*this._pixelRatio,this._height*this._pixelRatio,{type:Te}),c.texture.name="EffectComposer.rt1"}else this._width=c.width,this._height=c.height;this.renderTarget1=c,this.renderTarget2=c.clone(),this.renderTarget2.texture.name="EffectComposer.rt2",this.writeBuffer=this.renderTarget1,this.readBuffer=this.renderTarget2,this.renderToScreen=!0,this.passes=[],this.copyPass=new Mt(Fe),this.copyPass.material.blending=Bs,this.timer=new oi}swapBuffers(){let e=this.readBuffer;this.readBuffer=this.writeBuffer,this.writeBuffer=e}addPass(e){this.passes.push(e),e.setSize(this._width*this._pixelRatio,this._height*this._pixelRatio)}insertPass(e,c){this.passes.splice(c,0,e),e.setSize(this._width*this._pixelRatio,this._height*this._pixelRatio)}removePass(e){let c=this.passes.indexOf(e);c!==-1&&this.passes.splice(c,1)}isLastEnabledPass(e){for(let c=e+1;c<this.passes.length;c++)if(this.passes[c].enabled)return!1;return!0}render(e){this.timer.update(),e===void 0&&(e=this.timer.getDelta());let c=this.renderer.getRenderTarget(),f=!1;for(let p=0,u=this.passes.length;p<u;p++){let o=this.passes[p];if(o.enabled!==!1){if(o.renderToScreen=this.renderToScreen&&this.isLastEnabledPass(p),o.render(this.renderer,this.writeBuffer,this.readBuffer,e,f),o.needsSwap){if(f){let v=this.renderer.getContext(),g=this.renderer.state.buffers.stencil;g.setFunc(v.NOTEQUAL,1,4294967295),this.copyPass.render(this.renderer,this.writeBuffer,this.readBuffer,e),g.setFunc(v.EQUAL,1,4294967295)}this.swapBuffers()}Je!==void 0&&(o instanceof Je?f=!0:o instanceof wt&&(f=!1))}}this.renderer.setRenderTarget(c)}reset(e){if(e===void 0){let c=this.renderer.getSize(new W);this._pixelRatio=this.renderer.getPixelRatio(),this._width=c.width,this._height=c.height,e=this.renderTarget1.clone(),e.setSize(this._width*this._pixelRatio,this._height*this._pixelRatio)}this.renderTarget1.dispose(),this.renderTarget2.dispose(),this.renderTarget1=e,this.renderTarget2=e.clone(),this.writeBuffer=this.renderTarget1,this.readBuffer=this.renderTarget2}setSize(e,c){this._width=e,this._height=c;let f=this._width*this._pixelRatio,p=this._height*this._pixelRatio;this.renderTarget1.setSize(f,p),this.renderTarget2.setSize(f,p);for(let u=0;u<this.passes.length;u++)this.passes[u].setSize(f,p)}setPixelRatio(e){this._pixelRatio=e,this.setSize(this._width,this._height)}dispose(){this.renderTarget1.dispose(),this.renderTarget2.dispose(),this.copyPass.dispose()}};var Rt=class extends ${constructor(e,c,f=null,p=null,u=null){super(),this.scene=e,this.camera=c,this.overrideMaterial=f,this.clearColor=p,this.clearAlpha=u,this.clear=!0,this.clearDepth=!1,this.needsSwap=!1,this.isRenderPass=!0,this._oldClearColor=new ue}render(e,c,f){let p=e.autoClear;e.autoClear=!1;let u,o;this.overrideMaterial!==null&&(o=this.scene.overrideMaterial,this.scene.overrideMaterial=this.overrideMaterial),this.clearColor!==null&&(e.getClearColor(this._oldClearColor),e.setClearColor(this.clearColor,e.getClearAlpha())),this.clearAlpha!==null&&(u=e.getClearAlpha(),e.setClearAlpha(this.clearAlpha)),this.clearDepth==!0&&e.clearDepth(),e.setRenderTarget(this.renderToScreen?null:f),this.clear===!0&&e.clear(e.autoClearColor,e.autoClearDepth,e.autoClearStencil),e.render(this.scene,this.camera),this.clearColor!==null&&e.setClearColor(this._oldClearColor),this.clearAlpha!==null&&e.setClearAlpha(u),this.overrideMaterial!==null&&(this.scene.overrideMaterial=o),e.autoClear=p}};var di={name:"LuminosityHighPassShader",uniforms:{tDiffuse:{value:null},luminosityThreshold:{value:1},smoothWidth:{value:1},defaultColor:{value:new ue(0)},defaultOpacity:{value:0}},vertexShader:`

		varying vec2 vUv;

		void main() {

			vUv = uv;

			gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

		}`,fragmentShader:`

		uniform sampler2D tDiffuse;
		uniform vec3 defaultColor;
		uniform float defaultOpacity;
		uniform float luminosityThreshold;
		uniform float smoothWidth;

		varying vec2 vUv;

		void main() {

			vec4 texel = texture2D( tDiffuse, vUv );

			float v = luminance( texel.xyz );

			vec4 outputColor = vec4( defaultColor.rgb, defaultOpacity );

			float alpha = smoothstep( luminosityThreshold, luminosityThreshold + smoothWidth, v );

			gl_FragColor = mix( outputColor, texel, alpha );

		}`};var Ie=class m extends ${constructor(e,c=1,f,p){super(),this.strength=c,this.radius=f,this.threshold=p,this.resolution=e!==void 0?new W(e.x,e.y):new W(256,256),this.clearColor=new ue(0,0,0),this.needsSwap=!1,this.renderTargetsHorizontal=[],this.renderTargetsVertical=[],this.nMips=5;let u=Math.round(this.resolution.x/2),o=Math.round(this.resolution.y/2);this.renderTargetBright=new Ee(u,o,{type:Te,depthBuffer:!1}),this.renderTargetBright.texture.name="UnrealBloomPass.bright",this.renderTargetBright.texture.generateMipmaps=!1;for(let A=0;A<this.nMips;A++){let b=new Ee(u,o,{type:Te,depthBuffer:!1});b.texture.name="UnrealBloomPass.h"+A,b.texture.generateMipmaps=!1,this.renderTargetsHorizontal.push(b);let Ge=new Ee(u,o,{type:Te,depthBuffer:!1});Ge.texture.name="UnrealBloomPass.v"+A,Ge.texture.generateMipmaps=!1,this.renderTargetsVertical.push(Ge),u=Math.round(u/2),o=Math.round(o/2)}let v=di;this.highPassUniforms=Pe.clone(v.uniforms),this.highPassUniforms.luminosityThreshold.value=p,this.highPassUniforms.smoothWidth.value=.01,this.materialHighPassFilter=new Y({uniforms:this.highPassUniforms,vertexShader:v.vertexShader,fragmentShader:v.fragmentShader}),this.separableBlurMaterials=[];let g=[6,10,14,18,22];u=Math.round(this.resolution.x/2),o=Math.round(this.resolution.y/2);for(let A=0;A<this.nMips;A++)this.separableBlurMaterials.push(this._getSeparableBlurMaterial(g[A])),this.separableBlurMaterials[A].uniforms.invSize.value=new W(1/u,1/o),u=Math.round(u/2),o=Math.round(o/2);this.compositeMaterial=this._getCompositeMaterial(this.nMips),this.compositeMaterial.uniforms.blurTexture1.value=this.renderTargetsVertical[0].texture,this.compositeMaterial.uniforms.blurTexture2.value=this.renderTargetsVertical[1].texture,this.compositeMaterial.uniforms.blurTexture3.value=this.renderTargetsVertical[2].texture,this.compositeMaterial.uniforms.blurTexture4.value=this.renderTargetsVertical[3].texture,this.compositeMaterial.uniforms.blurTexture5.value=this.renderTargetsVertical[4].texture,this.compositeMaterial.uniforms.bloomStrength.value=c,this.compositeMaterial.uniforms.bloomRadius.value=.1;let te=[1,.8,.6,.4,.2];this.compositeMaterial.uniforms.bloomFactors.value=te,this.bloomTintColors=[new k(1,1,1),new k(1,1,1),new k(1,1,1),new k(1,1,1),new k(1,1,1)],this.compositeMaterial.uniforms.bloomTintColors.value=this.bloomTintColors,this.copyUniforms=Pe.clone(Fe.uniforms),this.blendMaterial=new Y({uniforms:this.copyUniforms,vertexShader:Fe.vertexShader,fragmentShader:Fe.fragmentShader,premultipliedAlpha:!0,blending:X,depthTest:!1,depthWrite:!1,transparent:!0}),this._oldClearColor=new ue,this._oldClearAlpha=1,this._basic=new _e,this._fsQuad=new be(null)}dispose(){for(let e=0;e<this.renderTargetsHorizontal.length;e++)this.renderTargetsHorizontal[e].dispose();for(let e=0;e<this.renderTargetsVertical.length;e++)this.renderTargetsVertical[e].dispose();this.renderTargetBright.dispose();for(let e=0;e<this.separableBlurMaterials.length;e++)this.separableBlurMaterials[e].dispose();this.compositeMaterial.dispose(),this.blendMaterial.dispose(),this._basic.dispose(),this._fsQuad.dispose()}setSize(e,c){let f=Math.round(e/2),p=Math.round(c/2);this.renderTargetBright.setSize(f,p);for(let u=0;u<this.nMips;u++)this.renderTargetsHorizontal[u].setSize(f,p),this.renderTargetsVertical[u].setSize(f,p),this.separableBlurMaterials[u].uniforms.invSize.value=new W(1/f,1/p),f=Math.round(f/2),p=Math.round(p/2)}render(e,c,f,p,u){e.getClearColor(this._oldClearColor),this._oldClearAlpha=e.getClearAlpha();let o=e.autoClear;e.autoClear=!1,e.setClearColor(this.clearColor,0),u&&e.state.buffers.stencil.setTest(!1),this.renderToScreen&&(this._fsQuad.material=this._basic,this._basic.map=f.texture,e.setRenderTarget(null),e.clear(),this._fsQuad.render(e)),this.highPassUniforms.tDiffuse.value=f.texture,this.highPassUniforms.luminosityThreshold.value=this.threshold,this._fsQuad.material=this.materialHighPassFilter,e.setRenderTarget(this.renderTargetBright),e.clear(),this._fsQuad.render(e);let v=this.renderTargetBright;for(let g=0;g<this.nMips;g++)this._fsQuad.material=this.separableBlurMaterials[g],this.separableBlurMaterials[g].uniforms.colorTexture.value=v.texture,this.separableBlurMaterials[g].uniforms.direction.value=m.BlurDirectionX,e.setRenderTarget(this.renderTargetsHorizontal[g]),e.clear(),this._fsQuad.render(e),this.separableBlurMaterials[g].uniforms.colorTexture.value=this.renderTargetsHorizontal[g].texture,this.separableBlurMaterials[g].uniforms.direction.value=m.BlurDirectionY,e.setRenderTarget(this.renderTargetsVertical[g]),e.clear(),this._fsQuad.render(e),v=this.renderTargetsVertical[g];this._fsQuad.material=this.compositeMaterial,this.compositeMaterial.uniforms.bloomStrength.value=this.strength,this.compositeMaterial.uniforms.bloomRadius.value=this.radius,this.compositeMaterial.uniforms.bloomTintColors.value=this.bloomTintColors,e.setRenderTarget(this.renderTargetsHorizontal[0]),e.clear(),this._fsQuad.render(e),this._fsQuad.material=this.blendMaterial,this.copyUniforms.tDiffuse.value=this.renderTargetsHorizontal[0].texture,u&&e.state.buffers.stencil.setTest(!0),this.renderToScreen?(e.setRenderTarget(null),this._fsQuad.render(e)):(e.setRenderTarget(f),this._fsQuad.render(e)),e.setClearColor(this._oldClearColor,this._oldClearAlpha),e.autoClear=o}_getSeparableBlurMaterial(e){let c=[],f=e/3;for(let o=0;o<e;o++)c.push(.39894*Math.exp(-.5*o*o/(f*f))/f);let p=[],u=[];for(let o=1;o<e;o+=2){let v=c[o],g=o+1<e?c[o+1]:0,te=v+g;p.push((o*v+(o+1)*g)/te),u.push(te)}return new Y({defines:{KERNEL_PAIRS:p.length},uniforms:{colorTexture:{value:null},invSize:{value:new W(.5,.5)},direction:{value:new W(.5,.5)},centerWeight:{value:c[0]},gaussianOffsets:{value:p},gaussianWeights:{value:u}},vertexShader:`

				varying vec2 vUv;

				void main() {

					vUv = uv;
					gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

				}`,fragmentShader:`

				#include <common>

				varying vec2 vUv;

				uniform sampler2D colorTexture;
				uniform vec2 invSize;
				uniform vec2 direction;
				uniform float centerWeight;
				uniform float gaussianOffsets[KERNEL_PAIRS];
				uniform float gaussianWeights[KERNEL_PAIRS];

				void main() {

					vec3 diffuseSum = texture2D( colorTexture, vUv ).rgb * centerWeight;

					for ( int i = 0; i < KERNEL_PAIRS; i ++ ) {

						vec2 uvOffset = direction * invSize * gaussianOffsets[ i ];
						vec3 sample1 = texture2D( colorTexture, vUv + uvOffset ).rgb;
						vec3 sample2 = texture2D( colorTexture, vUv - uvOffset ).rgb;
						diffuseSum += ( sample1 + sample2 ) * gaussianWeights[ i ];

					}

					gl_FragColor = vec4( diffuseSum, 1.0 );

				}`})}_getCompositeMaterial(e){return new Y({defines:{NUM_MIPS:e},uniforms:{blurTexture1:{value:null},blurTexture2:{value:null},blurTexture3:{value:null},blurTexture4:{value:null},blurTexture5:{value:null},bloomStrength:{value:1},bloomFactors:{value:null},bloomTintColors:{value:null},bloomRadius:{value:0}},vertexShader:`

				varying vec2 vUv;

				void main() {

					vUv = uv;
					gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

				}`,fragmentShader:`

				varying vec2 vUv;

				uniform sampler2D blurTexture1;
				uniform sampler2D blurTexture2;
				uniform sampler2D blurTexture3;
				uniform sampler2D blurTexture4;
				uniform sampler2D blurTexture5;
				uniform float bloomStrength;
				uniform float bloomRadius;
				uniform float bloomFactors[NUM_MIPS];
				uniform vec3 bloomTintColors[NUM_MIPS];

				float lerpBloomFactor( const in float factor ) {

					float mirrorFactor = 1.2 - factor;
					return mix( factor, mirrorFactor, bloomRadius );

				}

				void main() {

					// 3.0 for backwards compatibility with previous alpha-based intensity
					vec3 bloom = 3.0 * bloomStrength * (
						lerpBloomFactor( bloomFactors[ 0 ] ) * bloomTintColors[ 0 ] * texture2D( blurTexture1, vUv ).rgb +
						lerpBloomFactor( bloomFactors[ 1 ] ) * bloomTintColors[ 1 ] * texture2D( blurTexture2, vUv ).rgb +
						lerpBloomFactor( bloomFactors[ 2 ] ) * bloomTintColors[ 2 ] * texture2D( blurTexture3, vUv ).rgb +
						lerpBloomFactor( bloomFactors[ 3 ] ) * bloomTintColors[ 3 ] * texture2D( blurTexture4, vUv ).rgb +
						lerpBloomFactor( bloomFactors[ 4 ] ) * bloomTintColors[ 4 ] * texture2D( blurTexture5, vUv ).rgb
					);

					float bloomAlpha = max( bloom.r, max( bloom.g, bloom.b ) );
					gl_FragColor = vec4( bloom, bloomAlpha );

				}`})}};Ie.BlurDirectionX=new W(1,0);Ie.BlurDirectionY=new W(0,1);var et={name:"OutputShader",uniforms:{tDiffuse:{value:null},toneMappingExposure:{value:1}},vertexShader:`
		precision highp float;

		uniform mat4 modelViewMatrix;
		uniform mat4 projectionMatrix;

		attribute vec3 position;
		attribute vec2 uv;

		varying vec2 vUv;

		void main() {

			vUv = uv;
			gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

		}`,fragmentShader:`

		precision highp float;

		uniform sampler2D tDiffuse;

		#include <tonemapping_pars_fragment>
		#include <colorspace_pars_fragment>

		varying vec2 vUv;

		void main() {

			gl_FragColor = texture2D( tDiffuse, vUv );

			// tone mapping

			#ifdef LINEAR_TONE_MAPPING

				gl_FragColor.rgb = LinearToneMapping( gl_FragColor.rgb );

			#elif defined( REINHARD_TONE_MAPPING )

				gl_FragColor.rgb = ReinhardToneMapping( gl_FragColor.rgb );

			#elif defined( CINEON_TONE_MAPPING )

				gl_FragColor.rgb = CineonToneMapping( gl_FragColor.rgb );

			#elif defined( ACES_FILMIC_TONE_MAPPING )

				gl_FragColor.rgb = ACESFilmicToneMapping( gl_FragColor.rgb );

			#elif defined( AGX_TONE_MAPPING )

				gl_FragColor.rgb = AgXToneMapping( gl_FragColor.rgb );

			#elif defined( NEUTRAL_TONE_MAPPING )

				gl_FragColor.rgb = NeutralToneMapping( gl_FragColor.rgb );

			#elif defined( CUSTOM_TONE_MAPPING )

				gl_FragColor.rgb = CustomToneMapping( gl_FragColor.rgb );

			#endif

			// color space

			#ifdef SRGB_TRANSFER

				gl_FragColor = sRGBTransferOETF( gl_FragColor );

			#endif

		}`};var St=class extends ${constructor(){super(),this.isOutputPass=!0,this.uniforms=Pe.clone(et.uniforms),this.material=new Js({name:et.name,uniforms:this.uniforms,vertexShader:et.vertexShader,fragmentShader:et.fragmentShader}),this._fsQuad=new be(this.material),this._outputColorSpace=null,this._toneMapping=null}render(e,c,f){this.uniforms.tDiffuse.value=f.texture,this.uniforms.toneMappingExposure.value=e.toneMappingExposure,(this._outputColorSpace!==e.outputColorSpace||this._toneMapping!==e.toneMapping)&&(this._outputColorSpace=e.outputColorSpace,this._toneMapping=e.toneMapping,this.material.defines={},Vs.getTransfer(this._outputColorSpace)===Os&&(this.material.defines.SRGB_TRANSFER=""),this._toneMapping===Is?this.material.defines.LINEAR_TONE_MAPPING="":this._toneMapping===Gs?this.material.defines.REINHARD_TONE_MAPPING="":this._toneMapping===Ns?this.material.defines.CINEON_TONE_MAPPING="":this._toneMapping===xt?this.material.defines.ACES_FILMIC_TONE_MAPPING="":this._toneMapping===Us?this.material.defines.AGX_TONE_MAPPING="":this._toneMapping===Ls?this.material.defines.NEUTRAL_TONE_MAPPING="":this._toneMapping===Ds&&(this.material.defines.CUSTOM_TONE_MAPPING=""),this.material.needsUpdate=!0),this.renderToScreen===!0?(e.setRenderTarget(null),this._fsQuad.render(e)):(e.setRenderTarget(c),this.clear&&e.clear(e.autoClearColor,e.autoClearDepth,e.autoClearStencil),this._fsQuad.render(e))}dispose(){this.material.dispose(),this._fsQuad.dispose()}};var mi=m=>(m=S(m),m*m*m*(m*(m*6-15)+10)),Ct=m=>1-Math.pow(1-S(m),3),_t=m=>{m=S(m);let e=1.9;return 1+(e+1)*Math.pow(m-1,3)+e*Math.pow(m-1,2)},Me=(m,e=0,c=0)=>{let f=Math.sin(m*127.1+e*311.7+c*74.7)*43758.5453;return f-Math.floor(f)},Z=m=>new ue(m),xi=[[118,3.4],[52,3.4],[190,3.4],[262,3.4],[334,3.4],[222,5.6],[20,5.6],[152,5.6],[300,5.6],[84,5.6],[356,7],[190,7],[122,7],[262,7],[48,7.4],[226,7.4],[312,7.4],[160,8.6],[20,8.8],[88,8.8],[244,8.8],[286,8.8],[334,8.8],[204,8.8],[64,9.6],[138,9.6],[180,9.8],[270,9.9],[0,9.9],[110,10]],Vi=xi.length,Wi=6,ce=.72,tt=.9,gi=1352,vi=856;function Hr({canvas:m,els:e,tier:c,reduced:f,manual:p,onTag:u}){let o=c!=="full",v=gi,g=vi,te=1,A=new ni({canvas:m,antialias:!o,preserveDrawingBuffer:p,powerPreference:"high-performance"});A.toneMapping=xt,A.toneMappingExposure=1.1;let b=new ks;b.background=Z(592650);let Ge=new ai(A);b.environment=Ge.fromScene(new li,.04).texture,b.environmentIntensity=.55;let fe=new ti(34,v/g,.1,120),re=null,me=null,rs=null;o||(rs=new Ee(v,g,{type:Te,samples:4}),re=new yt(A,rs),re.addPass(new Rt(b,fe)),me=new Ie(new W(v,g),.42,.55,.32),re.addPass(me),re.addPass(new St));let He=(()=>{let t=document.createElement("canvas");t.width=t.height=128;let i=t.getContext("2d"),l=i.createRadialGradient(64,64,0,64,64,64);return l.addColorStop(0,"rgba(255,255,255,1)"),l.addColorStop(.25,"rgba(255,255,255,.5)"),l.addColorStop(1,"rgba(255,255,255,0)"),i.fillStyle=l,i.fillRect(0,0,128,128),new Ks(t)})(),oe=Z(7268256),st=Z(10935295),we=Z(16733509),os=Z(16764774),as=Z(16777215),ns=Z(13631472),ls={dark:{bg:592650,green:7268256,ice:10935295,red:16733509,amber:16764774,white:16777215,pulse:13631472,frost:15398655,motes:15267583,shell:10475263},light:{bg:o?15659758:15002084,green:2071131,ice:3113160,red:14696492,amber:13666832,white:872330,pulse:1474634,frost:9420774,motes:5938130,shell:5151708}},T=!1,he=[],Ti=1.24,Pt=()=>T?Fs:X,Ht=(t,i,l)=>{let a=Math.hypot(t,i);return .13*Math.sin(a*1.15-l*1.1)*S(a/2.5)+.07*Math.sin(t*.55+l*.6)*Math.cos(i*.45-l*.5)},ae={uT:{value:0},uWaveT:{value:0},uReveal:{value:30},uFreezeR:{value:0},uIce:{value:1},uDim:{value:1},uPx:{value:2.2},uFC:{value:new k},uLt:{value:0}},Ei=`uniform float uT,uWaveT,uReveal,uFreezeR,uIce,uDim,uPx,uLt;uniform vec3 uFC;attribute float aB;varying float vA,vK;varying vec3 vC;
float dy(vec2 p,float t){float r=length(p);return .13*sin(r*1.15-t*1.1)*clamp(r/2.5,0.,1.)+.07*sin(p.x*.55+t*.6)*cos(p.y*.45-t*.5);}
void main(){vec3 p=position;float r=length(p.xz);p.y+=dy(p.xz,uWaveT);
float d=distance(p.xz,uFC.xz);float ice=uFreezeR>0.01?smoothstep(uFreezeR,uFreezeR-1.4,d)*uIce:0.;
float front=uFreezeR>0.01?exp(-pow(d-uFreezeR,2.)*1.2)*smoothstep(24.,10.,uFreezeR):0.;
float sonar=exp(-pow(r-mod(uT*1.35,15.),2.)*1.6)*(1.-ice);
vec3 g=vec3(.05,.30,.16),gi=vec3(.30,.80,.50),ic=vec3(.20,.38,.60),w=vec3(.9,.97,1.);
vC=mix(g*(.45+aB*1.5)+gi*sonar*.8,ic*(.4+aB*1.2),ice)+w*front*1.6;
if(uLt>.5){vec3 lg=mix(vec3(.42,.66,.52),vec3(.06,.46,.25),aB);lg=mix(lg,vec3(.02,.42,.2),sonar*.7);vec3 li=mix(vec3(.5,.68,.86),vec3(.1,.42,.74),aB);
vC=mix(mix(lg,li,ice),vec3(.12,.46,.86),clamp(front,0.,1.));vK=clamp(.3+aB*.7+sonar*.5+front*.8,0.,1.);}else vK=1.;
float fade=1.-smoothstep(3.,11.,r);
vA=(.12+.88*fade)*(1.-smoothstep(uReveal-3.,uReveal,r))*uDim;
vec4 mv=modelViewMatrix*vec4(p,1.);gl_Position=projectionMatrix*mv;gl_PointSize=uPx*(1.+aB*1.5+sonar*2.+front*3.)*(14./-mv.z);}`,us=t=>`uniform float uLt;varying float vA,vK;varying vec3 vC;void main(){${t?"float d=length(gl_PointCoord-.5);if(d>.5)discard;float m=smoothstep(.5,.1,d);":"float m=1.;"}gl_FragColor=uLt>.5?vec4(vC,vA*m*vK):vec4(vC*vA*m,1.);}`;{let h=[],z=[],r=[],R=[],d=(F,E)=>{let y=1.2+F*.8,x=E/30*Math.PI*2;return[Math.cos(x)*y,0,Math.sin(x)*y]};for(let F=0;F<30;F++){for(let E=-1;E<12;E++){let y=E<0?[0,0,0]:d(E,F),x=d(E+1,F);for(let V=0;V<2;V++)h.push(pe(y[0],x[0],V/2),0,pe(y[2],x[2],V/2),pe(y[0],x[0],(V+1)/2),0,pe(y[2],x[2],(V+1)/2)),z.push(.25,.25)}for(let E=0;E<13;E++){let y=d(E,F),x=d(E,F+1),V=[(y[0]+x[0])/2*.972,0,(y[2]+x[2])/2*.972],se=E%3===0?.55:.12;h.push(...y,...V,...V,...x),z.push(se,se,se,se),r.push(...y),R.push(E%3===0?.9:.25)}}let w=(F,E)=>{let y=new Ce;return y.setAttribute("position",new de(F,3)),y.setAttribute("aB",new de(E,1)),y},O={uniforms:ae,vertexShader:Ei,transparent:!0,depthWrite:!1,blending:X},ee=new Y({...O,fragmentShader:us(0)}),Q=new Y({...O,fragmentShader:us(1)});he.push(ee,Q),b.add(new js(w(h,z),ee)),b.add(new Ze(w(r,R),Q))}let ge=new Se;ge.position.set(0,1.15,0),b.add(ge);let cs="varying vec3 vN,vV;void main(){vN=normalize(normalMatrix*normal);vec4 mv=modelViewMatrix*vec4(position,1.);vV=normalize(-mv.xyz);gl_Position=projectionMatrix*mv;}",fs="uniform vec3 uC;uniform float uI,uP,uB,uA;varying vec3 vN,vV;void main(){float f=pow(1.-abs(dot(normalize(vN),normalize(vV))),uP);gl_FragColor=vec4(uC*(uB+f*uI),uA>.5?clamp(f*uI,0.,1.):1.);}",At=new Y({uniforms:{uC:{value:oe.clone()},uI:{value:o?2.4:1.5},uP:{value:o?1.9:2.4},uB:{value:o?.1:.04},uA:{value:0}},vertexShader:cs,fragmentShader:fs});ge.add(new q(new Jt(.62,o?3:5),At));let Ne=new _e({color:oe.clone(),transparent:!0,opacity:.8,blending:X,depthWrite:!1});he.push(Ne);let zt=[1,1.28,1.5].map((t,i)=>{let l=new q(new $s(t,i===2?.006:.012,8,o?72:120,i===2?Math.PI*1.4:Math.PI*2),Ne);return ge.add(l),l}),De=new Et(new Tt({map:He,color:oe,blending:X,depthWrite:!1,transparent:!0,opacity:.3}));De.scale.setScalar(4),ge.add(De),he.push(De.material);let hs=new q(new Zt(.008,.008,1.15,6),Ne);hs.position.y=-.58,ge.add(hs);let Bt=new Se;b.add(Bt);let it=new Se;b.add(it);let ps=new Ys(.2,0);ps.scale(1,1.45,1);let ds=new es(.34,.37,48);ds.rotateX(-Math.PI/2);let ms=new es(.52,.53,48);ms.rotateX(-Math.PI/2);let bi=new Zt(.006,.006,ce,5),rt=new _e({color:oe.clone().multiplyScalar(.4),transparent:!0,opacity:.9,blending:X,depthWrite:!1}),Ue=new bt({map:He,size:.26,color:Z(13631472),transparent:!0,blending:X,depthWrite:!1});he.push(rt,Ue);let D=[],Le=[],ve=null,Ft=null,gs=null,Oe=t=>{let[i,l]=xi[t],a=i*Math.PI/180;return{a:i,r:l,x:Math.cos(a)*l,z:Math.sin(a)*l}};function Mi(t){t=(t||[]).slice(0,Vi);let i=t.map(r=>r.id+""+r.label+""+r.icon).join("");if(i===Ft){t.forEach((r,R)=>{D[R].health=r.health,D[R].el.dataset.health=r.health||"ok"});return}let l=Ft===null?null:new Set(D.map(r=>r.id));Ft=i;for(let r of D)r.mat.dispose(),r.hm.dispose(),r.sp.material.dispose(),r.el.remove();Bt.clear();for(let r of it.children)r.geometry.dispose();it.clear(),ve&&(b.remove(ve),ve.geometry.dispose()),D=t.map((r,R)=>{let d={...r,...Oe(R),i:R,home:R<Wi,born:l&&!l.has(r.id)?P:null},w=new Se;w.position.set(d.x,0,d.z);let O=new ts({color:793106,emissive:oe.clone(),emissiveIntensity:.9,flatShading:!0,roughness:.25,metalness:.3}),ee=new q(ps,O);ee.position.y=ce,w.add(ee);let Q=new _e({color:oe.clone(),transparent:!0,opacity:.55,blending:Pt(),depthWrite:!1,side:zs}),F=new q(ds,Q);w.add(F);let E=new q(ms,Q);w.add(E);let y=new q(bi,Q);y.position.y=ce/2,w.add(y);let x=new Et(new Tt({map:He,color:oe.clone(),blending:Pt(),depthWrite:!1,transparent:!0,opacity:.3}));x.scale.setScalar(1.3),x.position.y=ce,w.add(x),Bt.add(w);let V=vt("button.btag",{type:"button",tabindex:"-1",data:{bait:r.id,health:r.health||"ok"},on:{click:()=>u&&u(r.id)}},fi(r.icon,pi(r.icon)),vt("span.bt-l",$t(r.label)),vt("u"));return e.tags.append(V),Object.assign(d,{g:w,gem:ee,mat:O,hm:Q,halo:F,halo2:E,sp:x,stem:y,el:V,shown:!1})}),Le=[];let a=new Set,h=(r,R,d)=>{let w=new k(r.x,r.y??ce,r.z),O=new k(R.x,R.y??ce,R.z),ee=w.clone().add(O).multiplyScalar(.5);ee.y+=d;let Q=new qs(w,ee,O);it.add(new q(new Zs(Q,o?16:28,.011,5),rt)),Le.push(Q)};D.forEach((r,R)=>{r.r<4&&h({x:0,y:1.15,z:0},r,.5),D.map((d,w)=>[Math.hypot(d.x-r.x,d.z-r.z),w]).filter(d=>d[1]!==R).sort((d,w)=>d[0]-w[0]).slice(0,2).forEach(([d,w])=>{let O=Math.min(R,w)+"-"+Math.max(R,w);a.has(O)||(a.add(O),h(r,D[w],.35+d*.06))})});let z=new Ce;z.setAttribute("position",new de(new Float32Array(Math.max(1,Le.length*2)*3),3)),ve=new Ze(z,Ue),ve.frustumCulled=!1,b.add(ve),s&&Dt(),D.some(r=>r.born!==null)&&le(4),N()}let U=ci(1.12,2.3,o?2:3);U.visible=!1,b.add(U);let vs=new ss(16726562,0,3.2);U.add(vs);let Ve=new Et(new Tt({map:He,color:we,blending:X,depthWrite:!1,transparent:!0,opacity:.5}));Ve.scale.setScalar(1.7),U.add(Ve),he.push(Ve.material);let xs=22,It=new Ce;It.setAttribute("position",new de(new Float32Array(xs*3),3));let ye=new Ze(It,new bt({map:He,size:.22,color:we,transparent:!0,opacity:.6,blending:X,depthWrite:!1}));ye.frustumCulled=!1,ye.visible=!1,b.add(ye),he.push(ye.material);let J=new Se;J.visible=!1,b.add(J);let Ae=1.36,Ts=new ui(Ae,Ae,Ae,o?4:8,.13),wi=o?new ts({color:14085375,transparent:!0,opacity:.26,roughness:.05,metalness:.1,emissive:1455178,depthWrite:!1}):new ei({color:15135999,transmission:1,thickness:.28,roughness:.02,ior:1.31,metalness:0,attenuationColor:Z(10474751),attenuationDistance:3.5,envMapIntensity:2.4,emissive:795187,clearcoat:1,clearcoatRoughness:.03,specularIntensity:1});J.add(new q(Ts,wi));let We=new Y({uniforms:{uC:{value:Z(10475263)},uI:{value:o?1.1:.8},uP:{value:3},uB:{value:0},uA:{value:0}},vertexShader:cs,fragmentShader:fs,transparent:!0,blending:X,depthWrite:!1});he.push(We),J.add(new q(Ts,We));let Gt=new _e({color:Z(15398655).multiplyScalar(1.25)});{let t=o?36:70,i=new Qs(new Jt(1,0),Gt,t),l=new Ws;for(let a=0;a<t;a++){let h=[0,1,2].map(r=>(Me(a,r,5)-.5)*2),z=Math.floor(Me(a,9)*3);h[z]=Math.sign(h[z]||1)*(.8+Me(a,4)*.14);{let r=(z+1)%3;h[r]=Math.sign(h[r]||1)*(.72+Me(a,7)*.22)}l.position.set(h[0]*Ae*.46,h[1]*Ae*.46,h[2]*Ae*.46),l.scale.setScalar(.006+Me(a,8)*Me(a,3)*.022),l.rotation.set(a,a*2,a*3),l.updateMatrix(),i.setMatrixAt(a,l.matrix)}J.add(i)}let Es=new ii(14216447,2.2);Es.position.set(-4,7,5),b.add(Es);let ot=new ss(9425151,0,9);b.add(ot),b.add(new ri(10467496,.35));let ke=new Se;b.add(ke),ke.visible=!1;let at=o?40:90,Nt=new Ce;Nt.setAttribute("position",new de(new Float32Array(at*3),3));let Qe=new Ze(Nt,new bt({map:He,size:.06,color:Z(15267583),transparent:!0,opacity:.7,blending:X,depthWrite:!1}));Qe.frustumCulled=!1,ke.add(Qe),he.push(Qe.material);let yi=[...Array(at)].map((t,i)=>{let l=1-(i+.5)/at*2,a=Math.sqrt(1-l*l),h=i*2.39996;return[Math.cos(h)*a,l*.6+.2,Math.sin(h)*a,.5+Me(i,2)*1.6,Me(i,5)*6.283]}),P=0,xe=0,bs=0,Ms=0,G={screen:"",screenT0:0,introT0:null},s=null,nt=[],lt=t=>new Promise(i=>{nt.push({t,done:i})}),M=new k(Oe(0).x,tt,Oe(0).z);function Ri(t){let i=[],l=r=>r*Math.PI/180,a=(r,R,d=.2)=>i.push(new k(Math.cos(l(R))*r,d,Math.sin(l(R))*r)),h=Math.max(t.r+1.4,Math.min(t.r+2.2,9.4)),z=t.a+26;for(let r=Math.max(11,h+1.2);r>=h;r-=.6)a(r,z);for(let r=z-2;r>=t.a;r-=3)a(h,r);for(let r=h-.4;r>=t.r+.5;r-=.5)a(r,t.a);return a(t.r+.25,t.a,.45),i.push(new k(t.x,ce+.1,t.z)),new Xs(i,!1,"centripetal")}function Dt(){let t=D.find(l=>l.id===s.baitId)||null;s.bait=t;let i=t||Oe(0);s.a=i.a,s.r=i.r,M.set(i.x,tt,i.z),s.crawl=Ri({a:i.a,r:i.r,x:i.x,z:i.z}),J.position.copy(M),ke.position.copy(M),ot.position.set(M.x+1.4,2.2,M.z+2),e.intruder.querySelector(".in-l").textContent=s.program||As("scene.aProgram"),ws&&ys()}function Ut(t){s={baitId:t.baitId||"",label:t.label||"",program:t.program||"",u:0,uA:null,fz:null,melt:null,born:P},Dt()}let ut=()=>!!s&&s.fz!==null&&P>=s.fz,je=t=>{switch(t){case"baits":return[0,15.6,18.4,0,0,0,-186,-26,1];case"caught":return[M.x-2.6,5.4,M.z+9.4,M.x,.75,M.z,236,-70,.3];case"report":return[M.x-3.2,5.6,M.z+11.6,M.x,.75,M.z,452,-266,.24];case"history":return[0,5.5,17,0,0,0,300,240,.3];case"settings":return[0,5.5,17,0,0,0,-100,470,.2];case"trusted":return[0,6.5,18,0,0,0,-330,300,.28];case"catalog":return[0,13,21,0,0,0,0,520,.3];case"welcome":return[-2.2,8.6,17.5,0,.3,0,300,40,1];default:return[0,10.2,18,0,.3,0,-196,-20,1]}},ws=null,L={from:je("home"),to:je("home"),t0:-10,d:1},Lt=()=>{let t=mi((P-L.t0)/L.d);return L.to.map((i,l)=>pe(L.from[l],i,t))};function ys(){L.from=Lt(),L.to=je(G.screen),L.t0=P,L.d=Math.max(L.d,.01)}function Si(t,i={}){["home","baits","caught","report","history","settings","trusted","catalog","welcome"].includes(t)||(t="home");let l=!G.screen;if(G.screen===t&&!i.force)return;let a=t==="home"||t==="welcome";L.from=l?a?[0,15,25,0,.3,0,t==="home"?-196:300,-20,1]:je(t):Lt(),G.screen=t,L.to=je(t),L.t0=P,L.d=i.d||(l?a?3.6:.01:1.5),G.screenT0=P,ws=!0,l&&a&&!i.noIntro&&(G.introT0=P),le(L.d+3.2),N()}function Ot(t){Ut(t),s.u=1,s.fz=P-100,s.born=P-100,le(1),N()}function Ci(t,{crawl:i=2.6,from:l=0}={}){return f?(Ot(t),Promise.resolve()):(Ut(t),s.u=l,s.uA={from:l,to:1,t0:P,d:i,steps:Math.max(2,Math.round(6*(1-l)))},s.fz=P+i+.12,le(i+4),lt(s.fz+1.3))}function _i(t){f||(Ut(t),s.uA={from:0,to:.66,t0:P,d:2.6,steps:4},le(60))}function Pi(t){if(f||!s||s.fz!==null)return ut()||Ot(t||s||{}),Promise.resolve();if(t&&t.baitId&&t.baitId!==s.baitId){let i=s.u;s.baitId=t.baitId,s.label=t.label,s.program=t.program||s.program,Dt(),s.u=i}else t&&t.program&&(s.program=t.program,e.intruder.querySelector(".in-l").textContent=s.program);return s.uA={from:s.u,to:1,t0:P,d:.9,steps:2},s.fz=P+.9+.12,le(5),lt(s.fz+1.3)}function Hi(){return s?f||!ut()?(s=null,N(),Promise.resolve()):(s.melt=P,le(3),lt(P+1.7).then(()=>{s&&s.melt!==null&&(s=null,(G.screen==="caught"||G.screen==="report")&&ys())})):Promise.resolve()}function Ai(){s&&(s=null,N())}let zi=()=>s&&s.fz!==null&&P<s.fz?lt(s.fz+.15):Promise.resolve(),C=new k,ne=new ue,B={};function Ke(t,i){return C.copy(t).project(fe),i.x=(C.x*.5+.5)*v,i.y=(-C.y*.5+.5)*g,i.z=C.z,i}function Vt(t){let i=S(t-bs,0,.25);if(bs=t,P=t,!G.screen)return;let l=t-G.screenT0,a=ut(),h=a?t-s.fz:0,z=s?t-s.born:-1,r=s&&s.melt!==null?S((t-s.melt)/1.5):0,R=a?1-r:0;xe+=i*(1-R);let d=Lt(),w=Math.sin(t*.11)*.16+Math.sin(t*.05)*.06,O=d[0]-d[3],ee=d[2]-d[5],Q=Math.cos(w),F=Math.sin(w);fe.position.set(d[3]+O*Q-ee*F,d[1]+Math.sin(t*.17)*.12,d[5]+O*F+ee*Q),fe.lookAt(d[3],d[4],d[5]),fe.setViewOffset(v,g,-d[6]*v/gi,-d[7]*g/vi,v,g),fe.updateMatrixWorld(),fe.updateProjectionMatrix();let E=G.introT0!==null?t-G.introT0:99;ae.uT.value=t,ae.uWaveT.value=xe,ae.uReveal.value=Ct(E/2.6)*21,ae.uDim.value=d[8],ae.uFreezeR.value=a?Math.min(.6+h*11,40):0,ae.uIce.value=1-r,ae.uFC.value.set(M.x,0,M.z);let y=a?S(h/1.1)*(1-r):0,x=d[8];ge.visible=x>.33;let V=_t((E-.3)/1.1);ge.scale.setScalar(Math.max(.001,V)*S((x-.32)/.2)*(1+Math.sin(t*1.6)*.03)*pe(1,.8,y)),ne.copy(oe).lerp(st,y),At.uniforms.uC.value.copy(ne),Ne.color.copy(ne).multiplyScalar(T?1:.9*x),T&&(Ne.opacity=.85*x),De.material.color.copy(ne),De.material.opacity=(T?.14:o?.5:.28)*x;let se=xe;zt[0].rotation.set(1.2+se*.5,se*.35,0),zt[1].rotation.set(se*.3,1+se*.42,.4),zt[2].rotation.set(1.57,0,se*.7),rt.color.copy(ne).multiplyScalar(T?1:.38*x),T&&(rt.opacity=.25+.5*x);let pt=s&&s.fz!==null?s.fz-.12:1/0;for(let n of D){let ie=n.i,I=n.born!==null?_t((t-n.born-.3)/.9):1,_=Math.min(I,_t((E-.9-n.r*.14-ie%5*.05)/.8)),K=Ht(n.x,n.z,xe),mt=Math.hypot(n.x-M.x,n.z-M.z),gt=a?S((h*11-mt)/1.4)*(1-r):0,Ye=s&&s.bait===n;n.g.scale.setScalar(Math.max(.001,_));let $e=Ye&&a?S(h/.12)*(1-r):0;n.gem.scale.setScalar(1-$e),n.gem.visible=n.sp.visible=n.stem.visible=$e<.99,n.gem.position.y=ce+Math.sin(xe*1.3+ie)*.05*(1-R),n.gem.rotation.y=se*.7+ie,n.halo.position.y=K,n.halo2.position.y=K;let H=(t*.5+ie*.37)%1;n.halo2.scale.setScalar(1+H*1.4),ne.copy(n.health==="missing"?we:n.health==="error"?os:oe).lerp(st,gt);let Be=Ye&&t>pt-.1&&t<s.fz+.25;Be&&ne.copy(we).lerp(as,S((t-s.fz)*8));let Re=n.born!==null?Math.max(0,1-(t-n.born-.3)/2.4):0;n.mat.emissive.copy(ne),n.mat.emissiveIntensity=.95*(.25+.75*x)*(Be?3:1)*(n.health==="missing"?.45:1)*(1+Re*3),Re>0&&n.halo2.scale.setScalar(1+(1-Re)*4),n.hm.color.copy(ne).multiplyScalar(T?1:x),T&&(n.hm.opacity=.55*x),n.sp.material.color.copy(ne),n.sp.material.opacity=(T?.12:o?.5:.28)*x}if(ve&&Le.length){let n=ve.geometry.attributes.position;Le.forEach((ie,I)=>{for(let _=0;_<2;_++){let K=(xe*(.16+I%4*.03)+I*.37+_*.5)%1;ie.getPoint(K,C),n.setXYZ(I*2+_,C.x,C.y,C.z)}}),n.needsUpdate=!0,Ue.opacity=S((E-2)/1)*x,Ue.color.copy(ns).lerp(st,y)}U.visible=!!s,ye.visible=!!s&&!a;let qt=e.intruder;if(s){if(s.uA){let H=s.uA,Be=S((t-H.t0)/H.d),Re=H.steps;s.u=pe(H.from,H.to,(Math.floor(Be*Re)+mi(S(Be*Re%1*1.5)))/Re),Be>=1&&(s.u=H.to,s.uA=null)}let n=a?1:s.u;s.crawl.getPoint(S(n),U.position),n<.9&&(U.position.y=Ht(U.position.x,U.position.z,xe)+.26);let ie=a?S(h/.1):0;U.position.lerp(C.copy(M),ie);let I=t>pt,_=a?1:pe(.62,.8,n)*(I?1.15:1);U.scale.setScalar(_*S(z*3)*(1-Ct(r*1.4)));let K=a?Math.exp(-h*18):1,mt=a?s.fz:t;U.rotation.set(n*9+(a?.3:0),n*14+.4,Math.sin(mt*31)*.08*K);let gt=U.userData.spikes;for(let H=0;H<gt.length;H++)gt[H].scale.y=1+(a?.12*Math.sin(H*2.1):Math.sin(mt*5+H*1.7)*.3);vs.intensity=(a?1.3+Math.sin(t*1.6)*.3:3)*(1-r),Ve.material.opacity=a?0:T?.22:.5;let Ye=It.attributes.position;for(let H=0;H<xs;H++)s.crawl.getPoint(S(n-H*.006),C),C.y=Ht(C.x,C.z,xe)+.2,Ye.setXYZ(H,C.x,C.y,C.z);Ye.needsUpdate=!0;let $e=a?0:S(z*3)*(1-S((t-pt-.12)*8));$e>.01&&(Ke(U.position,B),qt.style.transform=`translate(${(B.x+22).toFixed(1)}px,${(B.y-52).toFixed(1)}px)`),qt.style.opacity=$e.toFixed(2)}else qt.style.opacity=0;let Yt=a?_t(h/.2)*(1-Ct(r*1.2)):0;if(J.visible=ke.visible=Yt>.001,J.visible){J.scale.setScalar(Math.max(.001,Yt)),J.rotation.y=-.13+Math.sin(t*.2)*.05,ot.intensity=10*S(Yt);let n=Nt.attributes.position,ie=Ct(h/.9);for(let I=0;I<at;I++){let _=yi[I],K=.9+ie*_[3]+Math.sin(t*.3+_[4])*.05;n.setXYZ(I,_[0]*K,_[1]*K+Math.sin(t*.4+_[4])*.06,_[2]*K)}n.needsUpdate=!0,Qe.material.opacity=(.25+.65*Math.exp(-h*1.2))*(1-r)}else ot.intensity=0;me&&(me.strength=(T?.16:.42)+(a?Math.exp(-h*5)*(T?.3:.7):0)),G.screen==="report"&&ft*.55>g||(re?re.render():A.render(b,fe)),Ms++;let j=G.screen,Ni=j==="caught"||j==="report",Di=(j==="home"||j==="welcome")&&(G.introT0!==null&&E<60?E>2.4:l>.5)&&!(s&&(a?r===0&&h>.3:t>pt)),dt=j==="baits"&&l>.5;for(let n of D){let I=s&&s.bait===n&&a&&r===0&&(j==="caught"?h>1.6:j==="home"),_=dt||Di&&n.home||I;if(_!==n.shown&&(n.shown=_,n.el.classList.toggle("show",_),n.el.tabIndex=_&&dt?0:-1),n.el.classList.toggle("hit",!!I),n.el.classList.toggle("sel",dt&&n.id===gs),!_&&!n.el.style.transform)continue;C.set(n.x,I?tt+1:ce+.42,n.z),Ke(C,B);let K=S(1.12-(B.z-.97)*9,.78,1.05);n.el.style.transform=`translate(${B.x.toFixed(1)}px,${B.y.toFixed(1)}px) translate(-50%,-100%) scale(${(dt?K*.94:K).toFixed(3)})`,n.el.style.zIndex=Math.round((1-B.z)*1e4)}let Xe=e.lone,Hs=!!s&&!s.bait&&a&&r===0&&!!s.label&&(j==="caught"?h>1.6:j==="home");Xe.classList.toggle("show",Hs),Hs&&(C.set(M.x,tt+1,M.z),Ke(C,B),Xe.style.transform=`translate(${B.x.toFixed(1)}px,${B.y.toFixed(1)}px) translate(-50%,-100%)`,Xe.dataset.l!==s.label&&(Xe.dataset.l=s.label,Xe.querySelector(".bt-l").textContent=$t(s.label)));let Ui=j==="caught"&&J.visible&&h>1.6&&r===0&&e.held.dataset.on==="1";e.held.classList.toggle("show",Ui),J.visible&&j==="caught"&&(Ke(C.set(M.x,.1,M.z),B),e.held.style.transform=`translate(${B.x.toFixed(1)}px,${(B.y+34).toFixed(1)}px) translateX(-50%)`);let qe=e.flash;a&&h<1&&!f?(Ke(C.set(M.x,ce,M.z),B),qe.style.setProperty("--fx",(B.x+88).toFixed(0)+"px"),qe.style.setProperty("--fy",(B.y+44).toFixed(0)+"px"),qe.style.opacity=(Math.exp(-h*7)*.75).toFixed(3)):qe.style.opacity!=="0"&&(qe.style.opacity="0"),m.style.transform=j==="report"&&ft?`translateY(${(-ft*.55).toFixed(1)}px)`:"",document.body.classList.toggle("icy",(Ni||j==="home")&&a&&r<.5),hi(t);for(let n=nt.length-1;n>=0;n--)t>=nt[n].t&&nt.splice(n,1)[0].done();if(Qt.length)for(let n of Qt)n(t)}let ct=0,Wt=0,kt=0,Rs=!1,ze=0,ft=0,Qt=[],le=t=>{kt=Math.max(kt,ze+t),ht()},Bi=30,Fi=o?30:60,jt=0,Ss=0,Kt=0;function Cs(t){if(ct=0,document.hidden)return;let i=ze<kt;if(!i&&!Rs&&(o||!document.hasFocus()))return;ct=requestAnimationFrame(Cs);let l=1e3/(i?Fi:Bi),a=t-Wt;if(a<l-3)return;let h=Math.min(a,250)/1e3;Wt=t,ze+=h;let z=performance.now();Vt(ze),!o&&Kt<2&&(jt+=performance.now()-z>24||a>2.2*l?1:0,++Ss>=120&&(jt>60&&(Kt++,Kt===1?(_s=1,Xt()):re=null),jt=Ss=0))}function ht(){p||f||!ct&&!document.hidden&&(Wt=performance.now()-16,ct=requestAnimationFrame(Cs))}function N(){if(!p){if(!f){ht();return}N.q||(N.q=!0,requestAnimationFrame(()=>{N.q=!1,ze+=100,Vt(ze)}))}}document.addEventListener("visibilitychange",()=>{document.hidden||(ht(),N())}),addEventListener("focus",()=>{le(.5),N()});let _s=o?1:2,Ps=1;function Xt(){te=Math.min(_s,(o?1:devicePixelRatio||1)*Ps),A.setPixelRatio(te),A.setSize(v,g,!1),re&&(re.setPixelRatio(te),re.setSize(v,g),me.setSize(v*te,g*te)),fe.aspect=v/g,ae.uPx.value=2.2*te}function Ii(t,i,l){v=Math.max(200,Math.round(t)),g=Math.max(200,Math.round(i)),Ps=l,Xt(),N()}Xt();function Gi(t){T=!!t;let i=T?ls.light:ls.dark;b.background=Z(i.bg),T&&!o&&b.background.multiplyScalar(Ti),A.toneMappingExposure=T?1:1.1,oe.set(i.green),st.set(i.ice),we.set(i.red),os.set(i.amber),as.set(i.white),ns.set(i.pulse),ae.uLt.value=T?1:0;for(let a of[...he,...D.flatMap(h=>[h.hm,h.sp.material])])a.blending=Pt(),a.needsUpdate=!0;let l=At.uniforms;l.uB.value=T?.62:o?.1:.04,l.uI.value=T?.7:o?2.4:1.5,l.uP.value=T?1.6:o?1.9:2.4,We.uniforms.uA.value=T?1:0,We.uniforms.uC.value.set(i.shell),We.uniforms.uI.value=T?.9:o?1.1:.8,Gt.color.set(i.frost),T||Gt.color.multiplyScalar(1.25),Qe.material.color.set(i.motes),Ve.material.color.copy(we),ye.material.color.copy(we),ye.material.opacity=T?.45:.6,Ue.size=T?.2:.26,me&&(me.threshold=T?.96:.32,me.radius=T?.4:.55),le(.5),N()}return{setTheme:Gi,setBaits:Mi,go:Si,showFrozen:Ot,playCatch:Ci,approach:_i,strike:Pi,melt:Hi,clearCatch:Ai,whenFrozen:zi,resize:Ii,invalidate:N,busy:le,frame:Vt,select(t){gs=t,N()},aim(t){if(s)return;let i=D.find(l=>l.id===t)||Oe(0);M.set(i.x,tt,i.z)},setScroll(t){ft=t,f&&N()},setKeepAwake(t){Rs=t,ht()},onFrame(t){Qt.push(t)},get catching(){return!!s&&!ut()},get hasCatch(){return!!s},get catchBait(){return s?s.baitId:""},get time(){return P},frames:()=>Ms,light:o}}export{Hr as createScene};
