//! The RI-2 WebAssembly host (D22). It loads a core module, reads its interface and its imports,
//! and runs it under fuel. Each run gets a fresh instance, so no run sees another's memory.
//!
//! Every component follows one interface. It exports `memory`, `alloc(len) -> ptr` and
//! `run(ptr, len) -> answer`. `answer` packs the address of the reply into its high 32 bits and the
//! reply's length into its low 32 bits. The request and the reply are canonical JSON, and the host
//! reads neither: the caller judges them.

use wasmi::{Config, Engine, ExternType, Linker, Module, Store, TrapCode, ValType};

/// The exports every component carries, with their parameter and result types.
const INTERFACE: [(&str, &[ValType], &[ValType]); 2] = [
    ("alloc", &[ValType::I32], &[ValType::I32]),
    ("run", &[ValType::I32, ValType::I32], &[ValType::I64]),
];

pub struct Host {
    engine: Engine,
}

pub struct Component {
    module: Module,
}

/// How one run ended.
pub enum Run {
    /// The component replied, after using `fuel` units of fuel.
    Reply { bytes: Vec<u8>, fuel: u64 },
    /// The fuel ran out before the component replied.
    OutOfFuel,
    /// The component stopped with a trap, or the host could not start it.
    Trap(String),
}

impl Default for Host {
    fn default() -> Self {
        let mut config = Config::default();
        config.consume_fuel(true);
        Host { engine: Engine::new(&config) }
    }
}

impl Host {
    /// Load a module. Refuses bytes that are not a valid core module.
    pub fn load(&self, bytes: &[u8]) -> Result<Component, String> {
        Module::new(&self.engine, bytes).map(|module| Component { module }).map_err(|e| e.to_string())
    }

    /// Run a component once on `request`, with `fuel` units of fuel. The host links no host
    /// functions, so a module that imports anything fails to start.
    pub fn run(&self, component: &Component, request: &[u8], fuel: u64) -> Run {
        let mut store = Store::new(&self.engine, ());
        if let Err(e) = store.set_fuel(fuel) {
            return Run::Trap(e.to_string());
        }
        let outcome = (|| {
            let instance = Linker::<()>::new(&self.engine).instantiate_and_start(&mut store, &component.module)?;
            let memory = instance.get_memory(&store, "memory").ok_or_else(|| wasmi::Error::new("no memory export"))?;
            let alloc = instance.get_typed_func::<u32, u32>(&store, "alloc")?;
            let run = instance.get_typed_func::<(u32, u32), u64>(&store, "run")?;
            let len = u32::try_from(request.len()).map_err(|_| wasmi::Error::new("the request is too long"))?;
            let at = alloc.call(&mut store, len)?;
            memory.write(&mut store, at as usize, request)?;
            let answer = run.call(&mut store, (at, len))?;
            let mut bytes = vec![0; (answer & 0xffff_ffff) as usize];
            memory.read(&store, (answer >> 32) as usize, &mut bytes)?;
            Ok::<_, wasmi::Error>(bytes)
        })();
        let left = store.get_fuel().unwrap_or(0);
        match outcome {
            Ok(bytes) => Run::Reply { bytes, fuel: fuel - left },
            Err(e) if left == 0 || e.as_trap_code() == Some(TrapCode::OutOfFuel) => Run::OutOfFuel,
            Err(e) => Run::Trap(e.to_string()),
        }
    }
}

impl Component {
    /// Each import as `module.name`.
    pub fn imports(&self) -> Vec<String> {
        self.module.imports().map(|i| format!("{}.{}", i.module(), i.name())).collect()
    }

    /// Where the module's exports differ from the interface. Empty when they match.
    pub fn interface(&self) -> Vec<String> {
        let mut found = Vec::new();
        let export = |name: &str| self.module.exports().find(|e| e.name() == name).map(|e| e.ty().clone());
        if !matches!(export("memory"), Some(ExternType::Memory(_))) {
            found.push("exports no memory named `memory`".to_string());
        }
        for (name, params, results) in INTERFACE {
            match export(name) {
                Some(ExternType::Func(f)) if f.params() == params && f.results() == results => {}
                Some(ExternType::Func(f)) => found.push(format!(
                    "`{name}` takes {:?} and gives {:?}, the interface asks {params:?} and {results:?}",
                    f.params(),
                    f.results()
                )),
                _ => found.push(format!("exports no function named `{name}`")),
            }
        }
        found
    }
}
